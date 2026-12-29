#ifndef QVEIL_TUN_H
#define QVEIL_TUN_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct QVeilUdpPeer QVeilUdpPeer;

uint32_t qveil_tun_abi_version(void);

QVeilUdpPeer* qveil_tun_peer_new(
    uint32_t local_index,
    uint32_t remote_index,
    const uint8_t* psk32,
    const uint8_t* header_key32
);

void qveil_tun_peer_free(QVeilUdpPeer* peer);

uint64_t qveil_tun_peer_rotate_psk(
    QVeilUdpPeer* peer,
    const uint8_t* next_psk32
);

ssize_t qveil_tun_peer_seal(
    const QVeilUdpPeer* peer,
    const uint8_t* in_pkt,
    size_t in_len,
    uint8_t* out_buf,
    size_t out_cap
);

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
