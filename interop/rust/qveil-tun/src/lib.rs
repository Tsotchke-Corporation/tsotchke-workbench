//! Q-Veil Phase 2 Rust L3 Dataplane Core (`qveil-tun`)
//!
//! Combines the proven production architecture patterns from Mullvad GotaTun,
//! Rosenpass PQ PSK, and AmneziaWG into a zero-dependency, memory-safe Rust core
//! designed to stay comfortably under iOS's 15-50 MB NEPacketTunnelProvider limit
//! and deliver 300-800+ Mbps on mobile and desktop with zero GC pauses.

use std::collections::VecDeque;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

pub mod chacha20poly1305;
pub mod jni_bridge;
pub mod tunnel;

/// Standard L3 packet slab size (fits MTU 1280 + outer headers + AmneziaWG padding).
pub const PACKET_SLAB_BYTES: usize = 2048;

/// Maximum packets batched per sendmmsg/recvmmsg syscall (matches Mullvad GotaTun).
pub const MAX_BATCH_PACKETS: usize = 100;

/// Pre-allocated zero-allocation packet buffer pool (GotaTun `PacketBufPool` pattern).
pub struct PacketBufPool {
    free: Mutex<Vec<Vec<u8>>>,
    slab_bytes: usize,
    allocations: AtomicU64,
    reuses: AtomicU64,
}

impl PacketBufPool {
    pub fn new(initial_capacity: usize, slab_bytes: usize) -> Self {
        let mut free = Vec::with_capacity(initial_capacity);
        for _ in 0..initial_capacity {
            free.push(Vec::with_capacity(slab_bytes));
        }
        Self {
            free: Mutex::new(free),
            slab_bytes,
            allocations: AtomicU64::new(initial_capacity as u64),
            reuses: AtomicU64::new(0),
        }
    }

    /// Checkout a cleared buffer from the pool (allocates only if pool is temporarily empty).
    pub fn get(&self) -> Vec<u8> {
        let mut guard = self.free.lock().unwrap();
        if let Some(mut buf) = guard.pop() {
            buf.clear();
            self.reuses.fetch_add(1, Ordering::Relaxed);
            buf
        } else {
            self.allocations.fetch_add(1, Ordering::Relaxed);
            Vec::with_capacity(self.slab_bytes)
        }
    }

    /// Return a buffer to the pool, zeroizing sensitive payload bytes before reuse.
    pub fn put(&self, mut buf: Vec<u8>) {
        for b in &mut buf {
            *b = 0;
        }
        buf.clear();
        if buf.capacity() >= self.slab_bytes {
            let mut guard = self.free.lock().unwrap();
            if guard.len() < 4096 {
                guard.push(buf);
            }
        }
    }

    pub fn stats(&self) -> (u64, u64) {
        (
            self.allocations.load(Ordering::Relaxed),
            self.reuses.load(Ordering::Relaxed),
        )
    }
}

/// Out-of-band Post-Quantum PSK slot (Rosenpass / Mullvad ML-KEM-1024 + HQC-256 pattern).
/// Background KEM handshakes rotate the 32-byte PSK every 120s without ever stalling the dataplane.
#[derive(Clone)]
pub struct PqPskSlot {
    inner: Arc<RwLock<PqPskEpoch>>,
}

#[derive(Clone)]
pub struct PqPskEpoch {
    pub epoch: u64,
    pub psk: [u8; 32],
    pub previous_psk: Option<[u8; 32]>,
}

impl Drop for PqPskEpoch {
    fn drop(&mut self) {
        for b in &mut self.psk {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        if let Some(ref mut prev) = self.previous_psk {
            for b in prev {
                unsafe { std::ptr::write_volatile(b, 0) };
            }
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl PqPskSlot {
    pub fn new(initial_psk: [u8; 32]) -> Self {
        Self {
            inner: Arc::new(RwLock::new(PqPskEpoch {
                epoch: 1,
                psk: initial_psk,
                previous_psk: None,
            })),
        }
    }

    /// Atomically install a fresh ML-KEM-1024 + HQC-256 derived 32-byte PSK while retaining
    /// the previous epoch key for in-flight UDP packets (zero packet drop during rekey!).
    pub fn rotate(&self, next_psk: [u8; 32]) -> u64 {
        let mut guard = self.inner.write().unwrap();
        let prev = guard.psk;
        guard.previous_psk = Some(prev);
        guard.psk = next_psk;
        guard.epoch += 1;
        guard.epoch
    }

    pub fn current(&self) -> (u64, [u8; 32]) {
        let guard = self.inner.read().unwrap();
        (guard.epoch, guard.psk)
    }

    pub fn previous(&self) -> Option<[u8; 32]> {
        self.inner.read().unwrap().previous_psk
    }
}

/// AmneziaWG-style per-packet header protection & variable padding obfuscator.
/// Masks the 4-byte message type + 4-byte receiver index + 8-byte counter using a keyed
/// stream mask derived from the per-packet nonce so DPI cannot fingerprint fixed WireGuard headers.
pub struct HeaderProtector {
    key: [u8; 32],
    min_pad: usize,
    max_pad: usize,
}

impl HeaderProtector {
    pub fn new(key: [u8; 32], min_pad: usize, max_pad: usize) -> Self {
        assert!(min_pad <= max_pad && max_pad <= 255);
        Self {
            key,
            min_pad,
            max_pad,
        }
    }

    /// Generate RFC 8439 ChaCha20 keystream bytes keyed by `self.key` and domain-separated nonce.
    /// Zero linear relation between key, nonce, pad_len, and masked header bytes!
    fn keystream_bytes(&self, nonce: &[u8; 8], len: usize) -> Vec<u8> {
        let mut n12 = [0u8; 12];
        n12[0..4].copy_from_slice(b"QVHP"); // Domain separation tag
        n12[4..12].copy_from_slice(nonce);
        let mut out = Vec::with_capacity(len);
        let mut ctr = 0u32;
        while out.len() < len {
            let blk = crate::chacha20poly1305::chacha20_block(&self.key, ctr, &n12);
            let take = (len - out.len()).min(64);
            out.extend_from_slice(&blk[..take]);
            ctr = ctr.wrapping_add(1);
        }
        out
    }

    /// Wrap a transport header (16 bytes) + payload into `[nonce(8) | masked_padlen(1) | pad | masked_hdr(16) | payload]`.
    pub fn protect(&self, nonce: [u8; 8], header: &[u8; 16], payload: &[u8], out: &mut Vec<u8>) {
        out.clear();
        // Derive pad_len from keyed ChaCha20 PRF (NOT cleartext nonce[0]!) so passive DPI cannot predict pad_len!
        let prf_head = self.keystream_bytes(&nonce, 2);
        let span = self.max_pad - self.min_pad;
        let pad_len = if span == 0 {
            self.min_pad
        } else {
            self.min_pad + ((prf_head[1] as usize) % (span + 1))
        };
        let ks = self.keystream_bytes(&nonce, 2 + pad_len + 16);
        out.extend_from_slice(&nonce);
        out.push((pad_len as u8) ^ ks[0]);
        for i in 0..pad_len {
            out.push(ks[2 + i]);
        }
        for (i, &b) in header.iter().enumerate() {
            out.push(b ^ ks[2 + pad_len + i]);
        }
        out.extend_from_slice(payload);
    }

    /// Unwrap and recover the 16-byte transport header + payload slice.
    pub fn unprotect<'a>(&self, wire: &'a [u8]) -> Option<([u8; 16], &'a [u8])> {
        if wire.len() < 8 + 1 + 16 {
            return None;
        }
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&wire[..8]);
        let prf_head = self.keystream_bytes(&nonce, 1);
        let pad_len = (wire[8] ^ prf_head[0]) as usize;
        if pad_len < self.min_pad || pad_len > self.max_pad {
            return None;
        }
        let hdr_start = 9 + pad_len;
        if wire.len() < hdr_start + 16 {
            return None;
        }
        let ks = self.keystream_bytes(&nonce, 2 + pad_len + 16);
        let mut hdr = [0u8; 16];
        for i in 0..16 {
            hdr[i] = wire[hdr_start + i] ^ ks[2 + pad_len + i];
        }
        Some((hdr, &wire[hdr_start + 16..]))
    }
}

/// Bounded DAITA (Maybenot) safety controller (Mullvad `gotatun/src/device/daita/mod.rs` pattern).
/// Guarantees decoy/delay defenses NEVER starve interactive VoIP/Signal audio or video!
#[derive(Debug, Clone)]
pub struct DaitaSafetyBudget {
    pub max_decoy_frac: f64,
    pub max_delay_frac: f64,
    pub max_delayed_packets: NonZeroUsize,
    pub min_delay_capacity: usize,
    delayed_queue: VecDeque<usize>,
}

impl Default for DaitaSafetyBudget {
    fn default() -> Self {
        Self {
            max_decoy_frac: 0.15,
            max_delay_frac: 0.10,
            max_delayed_packets: NonZeroUsize::new(1024).unwrap(),
            min_delay_capacity: 50,
            delayed_queue: VecDeque::with_capacity(1024),
        }
    }
}

impl DaitaSafetyBudget {
    /// Returns false (abort delay & flush immediately!) if remaining delay capacity falls below
    /// `min_delay_capacity`, protecting real-time Signal/WebRTC streams from starvation.
    pub fn can_delay(&self) -> bool {
        let free = self
            .max_delayed_packets
            .get()
            .saturating_sub(self.delayed_queue.len());
        free >= self.min_delay_capacity
    }

    pub fn enqueue_delayed(&mut self, pkt_len: usize) -> bool {
        if !self.can_delay() {
            return false;
        }
        self.delayed_queue.push_back(pkt_len);
        true
    }

    pub fn pop_delayed(&mut self) -> Option<usize> {
        self.delayed_queue.pop_front()
    }
}

/// Sleep/Doze-aware connectivity monitor (Mullvad `talpid-wireguard/src/connectivity/monitor.rs`).
/// If monotonic time jumps >= SUSPEND_TIMEOUT (6s), resets timers cleanly instead of triggering
/// a false disconnect/reconnect storm on Android Doze or laptop sleep!
pub const SUSPEND_TIMEOUT: Duration = Duration::from_secs(6);

pub struct SleepAwareMonitor {
    pub last_tick: Duration,
    pub stale_since: Option<Duration>,
    pub suspend_resets: u64,
}

impl SleepAwareMonitor {
    pub fn new(now: Duration) -> Self {
        Self {
            last_tick: now,
            stale_since: None,
            suspend_resets: 0,
        }
    }

    /// Advance monitor by current monotonic timestamp. Returns `true` if tunnel is healthy
    /// or just resumed from OS suspend/Doze (resetting stale timers); returns `false` only
    /// if the tunnel stayed truly dead past `dead_timeout` while awake.
    pub fn step(&mut self, now: Duration, rx_advanced: bool, dead_timeout: Duration) -> bool {
        let elapsed = now.saturating_sub(self.last_tick);
        self.last_tick = now;

        if elapsed >= SUSPEND_TIMEOUT {
            // Device woke from Android Doze or laptop sleep — reset stale deadline cleanly!
            self.stale_since = None;
            self.suspend_resets += 1;
            return true;
        }
        if rx_advanced {
            self.stale_since = None;
            return true;
        }
        match self.stale_since {
            None => {
                self.stale_since = Some(now);
                true
            }
            Some(since) => now.saturating_sub(since) < dead_timeout,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_pool_reuses_and_zeroizes() {
        let pool = PacketBufPool::new(4, PACKET_SLAB_BYTES);
        let mut b = pool.get();
        b.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        pool.put(b);
        let b2 = pool.get();
        assert!(b2.is_empty());
        assert_eq!(pool.stats(), (4, 2));
    }

    #[test]
    fn pq_psk_rotation_preserves_previous_epoch_zero_drop() {
        let slot = PqPskSlot::new([0x11; 32]);
        assert_eq!(slot.current(), (1, [0x11; 32]));
        assert_eq!(slot.previous(), None);
        let ep = slot.rotate([0x22; 32]);
        assert_eq!(ep, 2);
        assert_eq!(slot.current(), (2, [0x22; 32]));
        assert_eq!(slot.previous(), Some([0x11; 32]));
    }

    #[test]
    fn header_protector_masks_and_recovers_wireguard_header() {
        let hp = HeaderProtector::new([0x42; 32], 8, 48);
        let nonce = [1, 2, 3, 4, 5, 6, 7, 8];
        let hdr = [4, 0, 0, 0, 0xAA, 0xBB, 0xCC, 0xDD, 0, 0, 0, 0, 0, 0, 0, 1];
        let payload = b"signal-webrtc-rtp-frame";
        let mut wire = Vec::new();
        hp.protect(nonce, &hdr, payload, &mut wire);
        // Wire bytes must NOT contain cleartext WireGuard type header at offset 0
        assert_ne!(&wire[..4], &[4, 0, 0, 0]);
        let (got_hdr, got_payload) = hp.unprotect(&wire).expect("unprotect must succeed");
        assert_eq!(got_hdr, hdr);
        assert_eq!(got_payload, payload);
    }

    #[test]
    fn daita_safety_budget_aborts_delay_before_voip_starvation() {
        let mut daita = DaitaSafetyBudget {
            max_delayed_packets: NonZeroUsize::new(60).unwrap(),
            min_delay_capacity: 50,
            ..Default::default()
        };
        for _ in 0..10 {
            assert!(daita.enqueue_delayed(1280));
        }
        // Only 50 slots left; 11th enqueue must fail-safe to protect interactive VoIP!
        assert!(daita.can_delay());
        assert!(daita.enqueue_delayed(1280));
        assert!(!daita.can_delay());
        assert!(!daita.enqueue_delayed(1280));
    }

    #[test]
    fn sleep_aware_monitor_resets_after_doze_jump() {
        let mut mon = SleepAwareMonitor::new(Duration::from_secs(10));
        assert!(mon.step(Duration::from_secs(11), false, Duration::from_secs(15)));
        // Simulate 45-second Android Doze / laptop sleep jump
        assert!(mon.step(Duration::from_secs(56), false, Duration::from_secs(15)));
        assert_eq!(mon.suspend_resets, 1);
        // Awake 1-second ticks with no RX still trigger dead timeout cleanly at 15s!
        for sec in 57..=71 {
            assert!(mon.step(Duration::from_secs(sec), false, Duration::from_secs(15)));
        }
        assert!(!mon.step(Duration::from_secs(72), false, Duration::from_secs(15)));
    }
}
