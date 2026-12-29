/* Internal dispatch between coinlattice.c and the per-family backends. */
#ifndef COINLATTICE_INTERNAL_H
#define COINLATTICE_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

int coinlattice_mldsa_keypair(int level, uint8_t *pk, uint8_t *sk,
                      const uint8_t *seed);
int coinlattice_mldsa_sign(int level, uint8_t *sig, const uint8_t *msg, size_t msg_len,
                   const uint8_t *ctx, size_t ctx_len, const uint8_t *sk,
                   const uint8_t *rnd);
int coinlattice_mldsa_verify(int level, const uint8_t *sig, const uint8_t *msg,
                     size_t msg_len, const uint8_t *ctx, size_t ctx_len,
                     const uint8_t *pk);

size_t coinlattice_slh_pk_bytes(int alg);
size_t coinlattice_slh_sk_bytes(int alg);
size_t coinlattice_slh_sig_bytes(int alg);
const char *coinlattice_slh_name(int alg);
int coinlattice_slh_keypair(int alg, uint8_t *pk, uint8_t *sk, const uint8_t *seed);
int coinlattice_slh_sign(int alg, uint8_t *sig, const uint8_t *msg, size_t msg_len,
                 const uint8_t *ctx, size_t ctx_len, const uint8_t *sk,
                 const uint8_t *rnd);
int coinlattice_slh_verify(int alg, const uint8_t *sig, size_t sig_len,
                   const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
                   size_t ctx_len, const uint8_t *pk);

#define COINLATTICE_FALCON_SEED_BYTES 48
#define COINLATTICE_FALCON_RANDOM_BYTES 48

int coinlattice_falcon_is(int alg);
const char *coinlattice_falcon_name(int alg);
size_t coinlattice_falcon_pk_bytes(int alg);
size_t coinlattice_falcon_sk_bytes(int alg);
size_t coinlattice_falcon_sig_bytes(int alg);
int coinlattice_falcon_keypair(int alg, uint8_t *pk, uint8_t *sk, const uint8_t *seed);
int coinlattice_falcon_sign(int alg, uint8_t *sig, const uint8_t *msg, size_t msg_len,
                            size_t ctx_len, const uint8_t *sk, const uint8_t *rnd);
int coinlattice_falcon_verify(int alg, const uint8_t *sig, size_t sig_len,
                              const uint8_t *msg, size_t msg_len, size_t ctx_len,
                              const uint8_t *pk);

#endif /* COINLATTICE_INTERNAL_H */
