//! Authenticated, Header-Protected, Post-Quantum-PSK UDP L3 Dataplane (`QVeilUdpTunnel`)
//! + C ABI FFI entrypoints for Android JNI (`detachFd()` + `protect(socket)`) and iOS
//! `NEPacketTunnelProvider`.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::chacha20poly1305::{open_in_place, seal_in_place, ReplayWindow};
use crate::{HeaderProtector, PacketBufPool, PqPskSlot, PACKET_SLAB_BYTES};

/// Wire transport header (16 bytes before HeaderProtector XOR masking):
/// `[type(1)=0x04 | flags(1) | epoch_lo(2) | receiver_idx(4) | seq(8)]`
pub const MSG_TYPE_L3_DATA: u8 = 0x04;

pub struct QVeilUdpPeer {
    pub local_idx: u32,
    pub remote_idx: u32,
    pub remote_addr: SocketAddr,
    pub psk: PqPskSlot,
    pub header_protector: HeaderProtector,
    pub tx_seq: AtomicU64,
    pub rx_replay: Mutex<ReplayWindow>,
    pub pool: Arc<PacketBufPool>,
    pub tx_pkts: AtomicU64,
    pub rx_pkts: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub replay_drops: AtomicU64,
    pub auth_drops: AtomicU64,
    pub alive: AtomicBool,
}

impl QVeilUdpPeer {
    pub fn new(
        local_idx: u32,
        remote_idx: u32,
        remote_addr: SocketAddr,
        initial_psk: [u8; 32],
        header_key: [u8; 32],
    ) -> Self {
        Self {
            local_idx,
            remote_idx,
            remote_addr,
            psk: PqPskSlot::new(initial_psk),
            header_protector: HeaderProtector::new(header_key, 4, 24),
            tx_seq: AtomicU64::new(0),
            rx_replay: Mutex::new(ReplayWindow::default()),
            pool: Arc::new(PacketBufPool::new(256, PACKET_SLAB_BYTES)),
            tx_pkts: AtomicU64::new(0),
            rx_pkts: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            replay_drops: AtomicU64::new(0),
            auth_drops: AtomicU64::new(0),
            alive: AtomicBool::new(true),
        }
    }

    /// Seal one raw L3 IPv4/IPv6 packet into `wire_out` using the current ML-KEM-1024+HQC-256 PSK
    /// epoch (RFC 8439 ChaCha20-Poly1305) + AmneziaWG-style header protection.
    pub fn seal_l3_packet(&self, ip_pkt: &[u8], wire_out: &mut Vec<u8>) {
        let seq = self.tx_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let (epoch, key) = self.psk.current();

        let mut hdr = [0u8; 16];
        hdr[0] = MSG_TYPE_L3_DATA;
        hdr[1] = 0;
        hdr[2..4].copy_from_slice(&((epoch & 0xFFFF) as u16).to_be_bytes());
        hdr[4..8].copy_from_slice(&self.remote_idx.to_le_bytes());
        hdr[8..16].copy_from_slice(&seq.to_le_bytes());

        let mut nonce12 = [0u8; 12];
        nonce12[0..4].copy_from_slice(&((epoch & 0xFFFF_FFFF) as u32).to_le_bytes());
        nonce12[4..12].copy_from_slice(&seq.to_le_bytes());

        let mut ct = self.pool.get();
        ct.extend_from_slice(ip_pkt);
        seal_in_place(&key, &nonce12, &hdr, &mut ct);

        let mut hp_nonce = [0u8; 8];
        hp_nonce.copy_from_slice(&seq.to_le_bytes());
        // Mix receiver index into header nonce so identical seqs across peers never collide
        for i in 0..4 {
            hp_nonce[i] ^= self.remote_idx.to_le_bytes()[i];
        }
        self.header_protector.protect(hp_nonce, &hdr, &ct, wire_out);
        self.pool.put(ct);

        self.tx_pkts.fetch_add(1, Ordering::Relaxed);
        self.tx_bytes.fetch_add(ip_pkt.len() as u64, Ordering::Relaxed);
    }

    /// Unprotect, authenticate (supporting both current & previous PQ PSK epoch for zero-drop rekey),
    /// and replay-check one incoming UDP packet into `plain_out`.
    pub fn open_l3_packet(&self, wire_in: &[u8], plain_out: &mut Vec<u8>) -> bool {
        let Some((hdr, ct_slice)) = self.header_protector.unprotect(wire_in) else {
            self.auth_drops.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        if hdr[0] != MSG_TYPE_L3_DATA {
            self.auth_drops.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let recv_idx = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        if recv_idx != self.local_idx {
            self.auth_drops.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let seq = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
        let wire_epoch_lo = u16::from_be_bytes(hdr[2..4].try_into().unwrap());
        let (cur_epoch, cur_key) = self.psk.current();

        let try_open = |ep: u64, key: &[u8; 32], out: &mut Vec<u8>| -> bool {
            out.clear();
            out.extend_from_slice(ct_slice);
            let mut nonce12 = [0u8; 12];
            nonce12[0..4].copy_from_slice(&((ep & 0xFFFF_FFFF) as u32).to_le_bytes());
            nonce12[4..12].copy_from_slice(&seq.to_le_bytes());
            open_in_place(key, &nonce12, &hdr, out)
        };

        let mut opened = false;
        if (cur_epoch & 0xFFFF) as u16 == wire_epoch_lo {
            opened = try_open(cur_epoch, &cur_key, plain_out);
        }
        if !opened && cur_epoch > 1 {
            if let Some(prev_key) = self.psk.previous() {
                if ((cur_epoch - 1) & 0xFFFF) as u16 == wire_epoch_lo {
                    opened = try_open(cur_epoch - 1, &prev_key, plain_out);
                }
            }
        }
        if !opened {
            plain_out.clear();
            self.auth_drops.fetch_add(1, Ordering::Relaxed);
            return false;
        }

        // Anti-replay check AFTER Poly1305 authentication (prevents unauthenticated DoS window shift!)
        if !self.rx_replay.lock().unwrap().check_and_mark(seq) {
            plain_out.clear();
            self.replay_drops.fetch_add(1, Ordering::Relaxed);
            return false;
        }

        self.rx_pkts.fetch_add(1, Ordering::Relaxed);
        self.rx_bytes
            .fetch_add(plain_out.len() as u64, Ordering::Relaxed);
        true
    }

    /// Send one raw L3 packet over `sock` to `self.remote_addr`.
    pub fn send_l3(&self, sock: &UdpSocket, ip_pkt: &[u8]) -> io::Result<usize> {
        let mut wire = self.pool.get();
        self.seal_l3_packet(ip_pkt, &mut wire);
        let n = sock.send_to(&wire, self.remote_addr)?;
        self.pool.put(wire);
        Ok(n)
    }

    /// Receive and authenticate one L3 packet from `sock` into `plain_out`.
    pub fn recv_l3(&self, sock: &UdpSocket, plain_out: &mut Vec<u8>) -> io::Result<bool> {
        let mut raw = [0u8; PACKET_SLAB_BYTES];
        let (n, _src) = sock.recv_from(&mut raw)?;
        Ok(self.open_l3_packet(&raw[..n], plain_out))
    }
}

/// C ABI FFI version probe so Android JNI & iOS Swift can verify `libqveil_tun` linkage.
#[no_mangle]
pub extern "C" fn qveil_tun_abi_version() -> u32 {
    0x0002_0002 // Phase 2 v2.2 (full C-ABI peer handle FFI)
}

/// Allocate an opaque `QVeilUdpPeer` handle for iOS Swift (`NEPacketTunnelProvider`) or Android JNI.
/// Caller must release with `qveil_tun_peer_free`.
#[no_mangle]
pub unsafe extern "C" fn qveil_tun_peer_new(
    local_index: u32,
    remote_index: u32,
    psk32: *const u8,
    header_key32: *const u8,
) -> *mut QVeilUdpPeer {
    if psk32.is_null() || header_key32.is_null() {
        return std::ptr::null_mut();
    }
    let mut psk = [0u8; 32];
    let mut hkey = [0u8; 32];
    std::ptr::copy_nonoverlapping(psk32, psk.as_mut_ptr(), 32);
    std::ptr::copy_nonoverlapping(header_key32, hkey.as_mut_ptr(), 32);
    let dummy: SocketAddr = "127.0.0.1:8444".parse().unwrap();
    Box::into_raw(Box::new(QVeilUdpPeer::new(
        local_index,
        remote_index,
        dummy,
        psk,
        hkey,
    )))
}

/// Free a `QVeilUdpPeer` allocated by `qveil_tun_peer_new` (zeroizes PSK memory on Drop).
#[no_mangle]
pub unsafe extern "C" fn qveil_tun_peer_free(peer: *mut QVeilUdpPeer) {
    if !peer.is_null() {
        drop(Box::from_raw(peer));
    }
}

/// Atomically install a rotated ML-KEM-1024 + HQC-256 32-byte PSK without dropping in-flight packets.
#[no_mangle]
pub unsafe extern "C" fn qveil_tun_peer_rotate_psk(
    peer: *mut QVeilUdpPeer,
    next_psk32: *const u8,
) -> u64 {
    if peer.is_null() || next_psk32.is_null() {
        return 0;
    }
    let mut psk = [0u8; 32];
    std::ptr::copy_nonoverlapping(next_psk32, psk.as_mut_ptr(), 32);
    (*peer).psk.rotate(psk)
}

/// Seal one raw IPv4/IPv6 packet into `out_buf`. Returns wire byte length, or -1 on error/overflow.
#[no_mangle]
pub unsafe extern "C" fn qveil_tun_peer_seal(
    peer: *const QVeilUdpPeer,
    in_pkt: *const u8,
    in_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> isize {
    if peer.is_null() || in_pkt.is_null() || out_buf.is_null() || in_len == 0 {
        return -1;
    }
    let pkt = std::slice::from_raw_parts(in_pkt, in_len);
    let mut wire = (*peer).pool.get();
    (*peer).seal_l3_packet(pkt, &mut wire);
    let wlen = wire.len();
    if wlen > out_cap {
        (*peer).pool.put(wire);
        return -1;
    }
    std::ptr::copy_nonoverlapping(wire.as_ptr(), out_buf, wlen);
    (*peer).pool.put(wire);
    wlen as isize
}

/// Authenticate, anti-replay check, and decrypt one wire datagram into `out_buf`.
/// Returns plaintext IP packet length, or -1 if unauthenticated/replayed/overflow.
#[no_mangle]
pub unsafe extern "C" fn qveil_tun_peer_open(
    peer: *const QVeilUdpPeer,
    in_wire: *const u8,
    in_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> isize {
    if peer.is_null() || in_wire.is_null() || out_buf.is_null() || in_len == 0 {
        return -1;
    }
    let wire = std::slice::from_raw_parts(in_wire, in_len);
    let mut plain = (*peer).pool.get();
    let ok = (*peer).open_l3_packet(wire, &mut plain);
    if !ok || plain.len() > out_cap {
        (*peer).pool.put(plain);
        return -1;
    }
    let plen = plain.len();
    std::ptr::copy_nonoverlapping(plain.as_ptr(), out_buf, plen);
    (*peer).pool.put(plain);
    plen as isize
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn rfc8439_chacha20_poly1305_test_vector() {
        // Official RFC 8439 Section 2.8.2 test vector
        let key: [u8; 32] = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ];
        let nonce: [u8; 12] = [
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];
        let aad: [u8; 12] = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_tag: [u8; 16] = [
            0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60,
            0x06, 0x91,
        ];

        let mut buf = pt.to_vec();
        seal_in_place(&key, &nonce, &aad, &mut buf);
        assert_eq!(&buf[buf.len() - 16..], &expected_tag);
        assert!(open_in_place(&key, &nonce, &aad, &mut buf));
        assert_eq!(buf.as_slice(), pt.as_slice());
    }

    #[test]
    fn udp_l3_dataplane_zero_drop_pq_rekey_and_replay_rejection() {
        let s_client = UdpSocket::bind("127.0.0.1:0").unwrap();
        let s_server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let psk1 = [0xA5; 32];
        let psk2 = [0x5A; 32];
        let hkey = [0x33; 32];

        let client = QVeilUdpPeer::new(100, 200, s_server.local_addr().unwrap(), psk1, hkey);
        let server = QVeilUdpPeer::new(200, 100, s_client.local_addr().unwrap(), psk1, hkey);

        // 1. Seal packet under epoch 1, rotate server to epoch 2 BEFORE receiving (in-flight packet!)
        let mut wire1 = Vec::new();
        let pkt1 = vec![0x45u8; 1280];
        client.seal_l3_packet(&pkt1, &mut wire1);
        server.psk.rotate(psk2);
        let mut out = Vec::new();
        assert!(server.open_l3_packet(&wire1, &mut out));
        assert_eq!(out, pkt1);

        // 2. Exact replay MUST be rejected
        assert!(!server.open_l3_packet(&wire1, &mut out));
        assert_eq!(server.replay_drops.load(Ordering::Relaxed), 1);

        // 3. Bit-flip tamper MUST be rejected before replay window
        let mut tampered = wire1.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(!server.open_l3_packet(&tampered, &mut out));
        assert_eq!(server.auth_drops.load(Ordering::Relaxed), 1);

        // 4. Live UDP send/recv round-trip under epoch 2
        client.psk.rotate(psk2);
        let pkt2 = vec![0x45u8; 1280];
        client.send_l3(&s_client, &pkt2).unwrap();
        assert!(server.recv_l3(&s_server, &mut out).unwrap());
        assert_eq!(out, pkt2);
    }

    #[test]
    fn benchmark_qveil_tun_seal_open_throughput() {
        let psk = [0x77; 32];
        let hkey = [0x99; 32];
        let dummy_addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let tx = QVeilUdpPeer::new(1, 2, dummy_addr, psk, hkey);
        let rx = QVeilUdpPeer::new(2, 1, dummy_addr, psk, hkey);

        let pkt = vec![0x45u8; 1280];
        let mut wire = Vec::with_capacity(2048);
        let mut plain = Vec::with_capacity(2048);

        let count = 10_000usize; // 12.8 MB
        let start = Instant::now();
        for _ in 0..count {
            tx.seal_l3_packet(&pkt, &mut wire);
            assert!(rx.open_l3_packet(&wire, &mut plain));
        }
        let elapsed = start.elapsed();
        let mbps = (count as f64 * 1280.0 * 8.0) / (elapsed.as_secs_f64() * 1_000_000.0);
        println!(
            "[qveil-tun] {}x 1280B seal+open (ChaCha20-Poly1305 + HeaderProtector + ReplayWindow) in {:?} = {:.1} Mbps",
            count, elapsed, mbps
        );
        assert_eq!(rx.rx_pkts.load(Ordering::Relaxed), count as u64);
    }

    #[test]
    fn c_abi_peer_handle_roundtrip_and_zero_drop_rekey() {
        let psk1 = [0x11u8; 32];
        let psk2 = [0x22u8; 32];
        let hkey = [0x33u8; 32];
        let pkt = vec![0x45u8; 1280];
        let mut wire = [0u8; 2048];
        let mut plain = [0u8; 2048];
        unsafe {
            assert_eq!(qveil_tun_abi_version(), 0x0002_0002);
            let tx = qveil_tun_peer_new(10, 20, psk1.as_ptr(), hkey.as_ptr());
            let rx = qveil_tun_peer_new(20, 10, psk1.as_ptr(), hkey.as_ptr());
            assert!(!tx.is_null() && !rx.is_null());

            let wlen = qveil_tun_peer_seal(tx, pkt.as_ptr(), pkt.len(), wire.as_mut_ptr(), wire.len());
            assert!(wlen > pkt.len() as isize);

            // Rotate receiver PSK before opening in-flight epoch-1 packet (zero drop!)
            assert_eq!(qveil_tun_peer_rotate_psk(rx, psk2.as_ptr()), 2);
            let plen = qveil_tun_peer_open(rx, wire.as_ptr(), wlen as usize, plain.as_mut_ptr(), plain.len());
            assert_eq!(plen as usize, pkt.len());
            assert_eq!(&plain[..plen as usize], pkt.as_slice());

            // Replay via C-ABI must fail (-1)
            assert_eq!(
                qveil_tun_peer_open(rx, wire.as_ptr(), wlen as usize, plain.as_mut_ptr(), plain.len()),
                -1
            );

            qveil_tun_peer_free(tx);
            qveil_tun_peer_free(rx);
        }
    }
}
