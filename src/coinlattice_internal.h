/* Internal interface between coinlattice.c and the ML-DSA backend. */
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


#endif /* COINLATTICE_INTERNAL_H */
