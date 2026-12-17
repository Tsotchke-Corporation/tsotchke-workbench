/*
 * Moonlab FIPS-203 ML-KEM-1024 + FIPS-204 ML-DSA-87 + FIPS-202 SHA3-256
 * Standalone Browser/Node WebAssembly Export Shim.
 *
 * All randomness (d, z, m, xi, rnd) is passed explicitly by the JS host
 * (e.g. WebCrypto crypto.getRandomValues / Node crypto.randomBytes).
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#include "mlkem/mlkem.h"
#include "pqc/hqc_spec.h"
#include "pqc/pqc_internal.h"
#include "pqc/slhdsa_spec.h"
#include "sha3/sha3.h"

/* Stub out moonlab_qrng_bytes since browser/WASM callers pass explicit seeds
 * to the deterministic FIPS-203/204 core functions (never calling *_qrng). */
int moonlab_qrng_bytes(uint8_t *buf, size_t len) {
    (void)buf;
    (void)len;
    return -1;
}

void moonlab_pqc_zeroize(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) *p++ = 0;
}

int moonlab_pqc_ct_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0 ? 1 : 0;
}

void *wasm_alloc(size_t n) {
    return malloc(n);
}

void wasm_free(void *p) {
    free(p);
}

int wasm_mlkem1024_keygen(uint8_t *ek, uint8_t *dk, const uint8_t *d, const uint8_t *z) {
    moonlab_mlkem1024_keygen(ek, dk, d, z);
    return moonlab_mlkem1024_check_ek(ek) && moonlab_mlkem1024_check_dk(dk) ? 0 : -1;
}

int wasm_mlkem1024_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *ek, const uint8_t *m) {
    if (!moonlab_mlkem1024_check_ek(ek)) return -2;
    moonlab_mlkem1024_encaps(ct, ss, ek, m);
    return 0;
}

int wasm_mlkem1024_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *dk) {
    if (!moonlab_mlkem1024_check_dk(dk)) return -2;
    moonlab_mlkem1024_decaps(ss, ct, dk);
    return 0;
}

int wasm_mldsa87_keygen(const uint8_t *xi, uint8_t *pk, uint8_t *sk) {
    return pqc_mldsa_fips204_keygen(MOONLAB_MLDSA_87, xi, pk, 2592u, sk, 4896u);
}

int wasm_mldsa87_sign(const uint8_t *sk, const uint8_t *msg, size_t msg_len, const uint8_t *rnd, uint8_t *sig) {
    size_t sig_len = 4627u;
    int rc = pqc_mldsa_fips204_sign(MOONLAB_MLDSA_87, sk, 4896u, msg, msg_len, NULL, 0u, rnd, sig, &sig_len);
    return (rc == 0 && sig_len == 4627u) ? 0 : -1;
}

int wasm_mldsa87_verify(const uint8_t *pk, const uint8_t *msg, size_t msg_len, const uint8_t *sig) {
    return pqc_mldsa_fips204_verify(MOONLAB_MLDSA_87, pk, 2592u, msg, msg_len, NULL, 0u, sig, 4627u) ? 1 : 0;
}

void wasm_sha3_256(uint8_t *out32, const uint8_t *in, size_t in_len) {
    sha3_ctx_t ctx;
    sha3_256_init(&ctx);
    sha3_update(&ctx, in, in_len);
    sha3_final(&ctx, out32);
}

size_t wasm_hqc256_sk_size(void) {
    return sizeof(moonlab_hqc256_spec_sk_t);
}

int wasm_hqc256_keygen(const uint8_t *seed40, uint8_t *out_pk, void *out_sk) {
    return moonlab_hqc256_spec_keygen(seed40, out_pk, (moonlab_hqc256_spec_sk_t *)out_sk);
}

int wasm_hqc256_encaps(const uint8_t *pk, const uint8_t *coins48, uint8_t *out_ct, uint8_t *out_ss) {
    return moonlab_hqc256_spec_encaps(pk, coins48, out_ct, out_ss);
}

int wasm_hqc256_decaps(const void *sk, const uint8_t *ct, uint8_t *out_ss) {
    return moonlab_hqc256_spec_decaps((const moonlab_hqc256_spec_sk_t *)sk, ct, out_ss);
}

int wasm_slhdsa_shake128f_keygen(const uint8_t *seed48, uint8_t *out_pk32, uint8_t *out_sk64) {
    return moonlab_slhdsa_shake128f_keygen(seed48, out_pk32, out_sk64);
}

int wasm_slhdsa_shake128f_sign(const uint8_t *sk64, const uint8_t *msg, size_t msg_len, uint8_t *out_sig17088) {
    return moonlab_slhdsa_shake128f_sign(sk64, msg, msg_len, out_sig17088);
}

int wasm_slhdsa_shake128f_verify(const uint8_t *pk32, const uint8_t *msg, size_t msg_len, const uint8_t *sig17088) {
    return moonlab_slhdsa_shake128f_verify(pk32, msg, msg_len, sig17088) ? 1 : 0;
}
