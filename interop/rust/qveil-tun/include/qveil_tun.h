/**
 * @file qveil_tun.h
 * @brief C-ABI Foreign Function Interface for `libqveil_tun` (Q-Veil Rust L3 UDP Dataplane).
 *
 * Exposes an opaque, thread-safe per-peer UDP dataplane handle (`QVeilUdpPeer`) implementing:
 *   - RFC 8439 ChaCha20-Poly1305 AEAD packet encryption and constant-time authentication.
 *   - AmneziaWG-style ChaCha20 header protection with variable 4..24-byte random-looking padding
 *     (wire overhead is 45..65 bytes per packet: 8B nonce + 1B masked pad length + 4..24B pad +
 *     16B masked transport header + 16B Poly1305 tag).
 *   - Zero-drop post-quantum PSK epoch rotation (retaining the previous epoch key for in-flight
 *     UDP datagrams) with volatile zeroization of key material on destruction.
 *   - 64-packet sliding-window anti-replay protection enforced strictly after Poly1305 verification.
 *
 * Target consumers: CGo (`interop/go/qveil/rust_tun_ffi.go`), iOS `NEPacketTunnelProvider` (Swift),
 * and Android JNI (`libqveil_tun.so`).
 *
 * ABI Version: `0x00020002` (Phase 2 v2.2).
 */

#ifndef QVEIL_TUN_H
#define QVEIL_TUN_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Opaque handle to a Rust-allocated Q-Veil L3 UDP tunnel peer.
 *
 * Ownership: Allocated by `qveil_tun_peer_new()` and MUST be released exactly once via
 * `qveil_tun_peer_free()`.
 *
 * Thread-safety: `qveil_tun_peer_seal()`, `qveil_tun_peer_open()`, and
 * `qveil_tun_peer_rotate_psk()` may be called concurrently on the same live handle from multiple
 * threads (internal sequence counter, PSK `RwLock`, replay window `Mutex`, and slab pool `Mutex`
 * are internally synchronized). `qveil_tun_peer_free()` MUST NOT be called concurrently with any
 * other operation on the same handle, and the handle MUST NOT be dereferenced after free.
 */
typedef struct QVeilUdpPeer QVeilUdpPeer;

/**
 * @brief Return the compiled C-ABI version of `libqveil_tun`.
 *
 * Callers (CGo, Swift, JNI) should probe this at initialization time to confirm dynamic/static
 * library linkage and header compatibility.
 *
 * Thread-safety: Safe to call concurrently from any thread at any time (pure constant).
 *
 * @return Packed 32-bit ABI version (`0x00020002` for Phase 2 v2.2).
 */
uint32_t qveil_tun_abi_version(void);

/**
 * @brief Allocate and initialize a new `QVeilUdpPeer` handle at PSK epoch 1.
 *
 * Copies `psk32` and `header_key32` into Rust-managed memory; caller retains ownership of both
 * input buffers and may zeroize/free them immediately after this call returns.
 *
 * Ownership & lifetime: Caller takes ownership of the returned heap pointer and MUST release it
 * with `qveil_tun_peer_free()` when done.
 *
 * Thread-safety: Safe to call concurrently from any thread.
 *
 * @param local_index   32-bit local receiver session index verified on incoming wire packets.
 * @param remote_index  32-bit remote receiver session index embedded in outgoing packet headers.
 * @param psk32         Non-null pointer to 32-byte initial AEAD pre-shared key (e.g., derived from
 *                      ML-KEM-1024 + HQC-256 + X25519 handshake). Must remain readable for 32 bytes.
 * @param header_key32  Non-null pointer to 32-byte ChaCha20 header-protection key. Must remain
 *                      readable for 32 bytes.
 * @return Newly allocated `QVeilUdpPeer*` on success, or `NULL` if `psk32` or `header_key32` is
 *         `NULL`.
 */
QVeilUdpPeer* qveil_tun_peer_new(
    uint32_t local_index,
    uint32_t remote_index,
    const uint8_t* psk32,
    const uint8_t* header_key32
);

/**
 * @brief Destroy a `QVeilUdpPeer` handle and securely zeroize its PSK key material.
 *
 * Drops the underlying Rust allocation, wiping both current and previous PSK epoch keys using
 * volatile memory writes and a sequentially consistent compiler fence.
 *
 * Ownership & lifetime: Consumes `peer`. Passing `NULL` is a safe no-op. Passing an already-freed
 * pointer or a pointer not returned by `qveil_tun_peer_new()` is undefined behavior.
 *
 * Thread-safety: MUST NOT race with any concurrent `qveil_tun_peer_seal()`,
 * `qveil_tun_peer_open()`, or `qveil_tun_peer_rotate_psk()` call on the same `peer`.
 *
 * @param peer  Handle previously returned by `qveil_tun_peer_new()`, or `NULL`.
 */
void qveil_tun_peer_free(QVeilUdpPeer* peer);

/**
 * @brief Atomically rotate the peer's 32-byte AEAD PSK to the next epoch with zero packet drop.
 *
 * Installs `next_psk32` as the active transmit/receive PSK and retains the immediately preceding
 * epoch key so in-flight UDP packets sealed under the prior epoch still authenticate cleanly.
 * Caller retains ownership of `next_psk32` and may zeroize/free it immediately after return.
 *
 * Thread-safety: Internally synchronized via an `RwLock`; safe to call concurrently with
 * `qveil_tun_peer_seal()` and `qveil_tun_peer_open()` on the same live `peer`.
 *
 * @param peer        Non-null `QVeilUdpPeer*` handle.
 * @param next_psk32  Non-null pointer to 32 bytes of fresh post-quantum PSK material.
 * @return New monotonically increasing epoch number (`>= 2`) on success, or `0` on error
 *         (`peer == NULL` or `next_psk32 == NULL`).
 */
uint64_t qveil_tun_peer_rotate_psk(
    QVeilUdpPeer* peer,
    const uint8_t* next_psk32
);

/**
 * @brief Encrypt, authenticate, and header-protect one raw L3 IPv4/IPv6 packet for UDP transmit.
 *
 * Increments the peer's monotonic 64-bit transmit sequence number, seals `in_pkt` under the
 * active PSK epoch with RFC 8439 ChaCha20-Poly1305 (binding the 16-byte transport header as AAD),
 * masks the header with `header_key32` and 4..24 bytes of keyed padding, and copies the wire
 * datagram into `out_buf`.
 *
 * Ownership & lifetime: Caller owns `in_pkt` and `out_buf`. Both buffers must be valid for their
 * stated lengths; `out_buf` must not alias `in_pkt`.
 *
 * Thread-safety: Safe to call concurrently from multiple threads on the same live `peer`.
 *
 * @param peer     Non-null `QVeilUdpPeer*` handle.
 * @param in_pkt   Non-null pointer to raw plaintext IPv4/IPv6 packet bytes.
 * @param in_len   Plaintext packet length in bytes (must be `> 0`).
 * @param out_buf  Non-null caller-allocated destination buffer for the wire datagram.
 * @param out_cap  Capacity of `out_buf` in bytes (should be at least `in_len + 65` bytes; `2048`
 *                 bytes recommended for 1280-byte MTU packets).
 * @return Positive wire datagram byte length written to `out_buf` on success, or `-1` on error
 *         (any pointer is `NULL`, `in_len == 0`, or `out_cap` is smaller than the sealed output).
 */
ssize_t qveil_tun_peer_seal(
    const QVeilUdpPeer* peer,
    const uint8_t* in_pkt,
    size_t in_len,
    uint8_t* out_buf,
    size_t out_cap
);

/**
 * @brief Unmask, authenticate, anti-replay check, and decrypt one incoming UDP wire datagram.
 *
 * Removes header protection, validates the message type (`0x04`) and `local_index`, verifies the
 * Poly1305 tag in constant time against the current PSK epoch (falling back to the immediately
 * previous epoch for in-flight rekey packets), checks and updates the 64-packet sliding anti-replay
 * window strictly AFTER authentication, and writes the plaintext IP packet to `out_buf`.
 *
 * Ownership & lifetime: Caller owns `in_wire` and `out_buf`. Both buffers must be valid for their
 * stated lengths; `out_buf` must not alias `in_wire`.
 *
 * Thread-safety: Safe to call concurrently from multiple threads on the same live `peer`.
 *
 * @param peer     Non-null `QVeilUdpPeer*` handle.
 * @param in_wire  Non-null pointer to incoming UDP wire datagram bytes.
 * @param in_len   Wire datagram length in bytes (must be `> 0`).
 * @param out_buf  Non-null caller-allocated destination buffer for the decrypted plaintext IP packet.
 * @param out_cap  Capacity of `out_buf` in bytes (recommended `>= in_len` or `2048` bytes).
 * @return Non-negative plaintext packet byte length written to `out_buf` on success, or `-1` on
 *         error (any pointer is `NULL`, `in_len == 0`, malformed header, wrong receiver index,
 *         Poly1305 authentication failure, replayed/too-old sequence number, or `out_cap` overflow).
 */
ssize_t qveil_tun_peer_open(
    const QVeilUdpPeer* peer,
    const uint8_t* in_wire,
    size_t in_len,
    uint8_t* out_buf,
    size_t out_cap
);

#ifdef __cplusplus
}
#endif

#endif /* QVEIL_TUN_H */
