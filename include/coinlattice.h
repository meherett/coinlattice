/*
 * coinlattice - post-quantum key generation, signatures and key encapsulation.
 *
 * One small C API over the three NIST post-quantum standards and Falcon:
 *   - ML-KEM  (FIPS 203): ML-KEM-512, ML-KEM-768, ML-KEM-1024
 *   - ML-DSA  (FIPS 204): ML-DSA-44, ML-DSA-65, ML-DSA-87
 *   - SLH-DSA (FIPS 205): all 12 parameter sets
 *   - Falcon  (round 3):  Falcon-512, Falcon-1024 (not yet FN-DSA, FIPS 206)
 *
 * Every function is deterministic: all randomness is passed in by the
 * caller. The library never calls an operating system random source, so the
 * same inputs give the same bytes on every platform.
 *
 * All functions return COINLATTICE_OK (0) on success and a negative COINLATTICE_ERR_* code
 * on failure, unless stated otherwise.
 */
#ifndef COINLATTICE_H
#define COINLATTICE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(COINLATTICE_STATIC)
#define COINLATTICE_API
#elif defined(_WIN32)
#if defined(COINLATTICE_BUILD)
#define COINLATTICE_API __declspec(dllexport)
#else
#define COINLATTICE_API __declspec(dllimport)
#endif
#elif defined(__GNUC__)
#define COINLATTICE_API __attribute__((visibility("default")))
#else
#define COINLATTICE_API
#endif

#define COINLATTICE_VERSION_MAJOR 0
#define COINLATTICE_VERSION_MINOR 1
#define COINLATTICE_VERSION_PATCH 0
#define COINLATTICE_VERSION "0.2.0"

/* Return codes */
#define COINLATTICE_OK 0
#define COINLATTICE_ERR_FAIL (-1)              /* internal failure */
#define COINLATTICE_ERR_INVALID_ALG (-2)       /* unknown algorithm identifier */
#define COINLATTICE_ERR_INVALID_ARG (-3)       /* bad pointer or length */
#define COINLATTICE_ERR_INVALID_KEY (-4)       /* malformed public or secret key */
#define COINLATTICE_ERR_INVALID_SIGNATURE (-5) /* signature did not verify */

/* Key encapsulation algorithms */
typedef enum {
  COINLATTICE_ML_KEM_512 = 1,
  COINLATTICE_ML_KEM_768 = 2,
  COINLATTICE_ML_KEM_1024 = 3
} coinlattice_kem_alg;

/* Signature algorithms */
typedef enum {
  COINLATTICE_ML_DSA_44 = 1,
  COINLATTICE_ML_DSA_65 = 2,
  COINLATTICE_ML_DSA_87 = 3,
  COINLATTICE_SLH_DSA_SHA2_128S = 10,
  COINLATTICE_SLH_DSA_SHA2_128F = 11,
  COINLATTICE_SLH_DSA_SHA2_192S = 12,
  COINLATTICE_SLH_DSA_SHA2_192F = 13,
  COINLATTICE_SLH_DSA_SHA2_256S = 14,
  COINLATTICE_SLH_DSA_SHA2_256F = 15,
  COINLATTICE_SLH_DSA_SHAKE_128S = 20,
  COINLATTICE_SLH_DSA_SHAKE_128F = 21,
  COINLATTICE_SLH_DSA_SHAKE_192S = 22,
  COINLATTICE_SLH_DSA_SHAKE_192F = 23,
  COINLATTICE_SLH_DSA_SHAKE_256S = 24,
  COINLATTICE_SLH_DSA_SHAKE_256F = 25,
  COINLATTICE_FALCON_512 = 30,
  COINLATTICE_FALCON_1024 = 31
} coinlattice_sig_alg;

#define COINLATTICE_KEM_SEED_BYTES 64          /* d || z            */
#define COINLATTICE_KEM_COINS_BYTES 32         /* encapsulation m   */
#define COINLATTICE_KEM_SHARED_SECRET_BYTES 32
#define COINLATTICE_SIG_MAX_CONTEXT_BYTES 255

/* Largest sizes over all algorithms, for callers that want fixed buffers. */
#define COINLATTICE_KEM_MAX_PUBLIC_KEY_BYTES 1568
#define COINLATTICE_KEM_MAX_SECRET_KEY_BYTES 3168
#define COINLATTICE_KEM_MAX_CIPHERTEXT_BYTES 1568
#define COINLATTICE_SIG_MAX_PUBLIC_KEY_BYTES 2592
#define COINLATTICE_SIG_MAX_SECRET_KEY_BYTES 4896
#define COINLATTICE_SIG_MAX_SIGNATURE_BYTES 49856
#define COINLATTICE_SIG_MAX_SEED_BYTES 96
#define COINLATTICE_SIG_MAX_RANDOM_BYTES 48

/* Library version string, e.g. "0.2.0". */
COINLATTICE_API const char *coinlattice_version(void);

/* ---------------------------------------------------------------- KEM --- */

/* Standard name ("ML-KEM-768"), or NULL for an unknown algorithm. */
COINLATTICE_API const char *coinlattice_kem_name(int alg);

/* Sizes in bytes; 0 for an unknown algorithm. */
COINLATTICE_API size_t coinlattice_kem_public_key_bytes(int alg);
COINLATTICE_API size_t coinlattice_kem_secret_key_bytes(int alg);
COINLATTICE_API size_t coinlattice_kem_ciphertext_bytes(int alg);

/*
 * ML-KEM.KeyGen_internal(d, z). seed is d || z (64 bytes).
 */
COINLATTICE_API int coinlattice_kem_keypair(int alg, uint8_t *pk, uint8_t *sk,
                            const uint8_t seed[COINLATTICE_KEM_SEED_BYTES]);

/*
 * ML-KEM.Encaps_internal(ek, m). coins is the 32-byte random message m and
 * MUST come from a cryptographically secure random source. The public key is
 * checked as required by FIPS 203; COINLATTICE_ERR_INVALID_KEY is returned if the
 * check fails.
 */
COINLATTICE_API int coinlattice_kem_encaps(int alg, uint8_t *ct,
                           uint8_t ss[COINLATTICE_KEM_SHARED_SECRET_BYTES],
                           const uint8_t *pk,
                           const uint8_t coins[COINLATTICE_KEM_COINS_BYTES]);

/*
 * ML-KEM.Decaps(dk, c). The secret key is checked as required by FIPS 203.
 */
COINLATTICE_API int coinlattice_kem_decaps(int alg, uint8_t ss[COINLATTICE_KEM_SHARED_SECRET_BYTES],
                           const uint8_t *ct, const uint8_t *sk);

/* --------------------------------------------------------- signatures --- */

/* Standard name ("ML-DSA-65", "SLH-DSA-SHA2-128s"), or NULL. */
COINLATTICE_API const char *coinlattice_sig_name(int alg);

/* Sizes in bytes; 0 for an unknown algorithm. */
COINLATTICE_API size_t coinlattice_sig_public_key_bytes(int alg);
COINLATTICE_API size_t coinlattice_sig_secret_key_bytes(int alg);
COINLATTICE_API size_t coinlattice_sig_signature_bytes(int alg);

/*
 * Key generation seed size:
 *   ML-DSA : 32 bytes (xi)
 *   SLH-DSA: 3n bytes (SK.seed || SK.prf || PK.seed), n = 16, 24 or 32
 *   Falcon : 48 bytes, fed to SHAKE256 as in the reference key generation
 */
COINLATTICE_API size_t coinlattice_sig_seed_bytes(int alg);

/*
 * Signing randomness size:
 *   ML-DSA : 32 bytes (rnd)
 *   SLH-DSA: n bytes (addrnd)
 *   Falcon : 48 bytes, fed to SHAKE256 for the salt and the sampler
 */
COINLATTICE_API size_t coinlattice_sig_random_bytes(int alg);

/*
 * ML-DSA.KeyGen_internal(xi), slh_keygen_internal(SK.seed, SK.prf, PK.seed)
 * or Falcon key generation. seed must be coinlattice_sig_seed_bytes(alg) long.
 *
 * Falcon keys use the reference encodings: the public key starts with the
 * byte 0x00 + logn (0x09 or 0x0A) and the secret key with 0x50 + logn.
 * Falcon arithmetic is emulated with integers, so a seed gives the same keys
 * on every platform.
 */
COINLATTICE_API int coinlattice_sig_keypair(int alg, uint8_t *pk, uint8_t *sk,
                            const uint8_t *seed);

/*
 * Pure (non pre-hash) signature over msg with an optional context string of
 * at most 255 bytes, as in ML-DSA.Sign / slh_sign.
 *
 * rnd points to coinlattice_sig_random_bytes(alg) random bytes for the hedged
 * (recommended) variant. Passing NULL selects the deterministic variant.
 *
 * sig must have room for coinlattice_sig_signature_bytes(alg) bytes; signatures have
 * a fixed length.
 *
 * Falcon has no context string and no deterministic variant: ctx_len must be
 * 0 and rnd must not be NULL (COINLATTICE_ERR_INVALID_ARG otherwise). The
 * signature is in Falcon's padded format (666 or 1280 bytes); removing the
 * trailing zero bytes gives the compressed format.
 */
COINLATTICE_API int coinlattice_sig_sign(int alg, uint8_t *sig, const uint8_t *msg,
                         size_t msg_len, const uint8_t *ctx, size_t ctx_len,
                         const uint8_t *sk, const uint8_t *rnd);

/*
 * Verify a pure signature. Returns COINLATTICE_OK if the signature is valid and
 * COINLATTICE_ERR_INVALID_SIGNATURE otherwise.
 *
 * Falcon accepts the compressed (variable length), padded and constant-time
 * formats, and requires ctx_len to be 0.
 */
COINLATTICE_API int coinlattice_sig_verify(int alg, const uint8_t *sig, size_t sig_len,
                           const uint8_t *msg, size_t msg_len,
                           const uint8_t *ctx, size_t ctx_len,
                           const uint8_t *pk);

#ifdef __cplusplus
}
#endif

#endif /* COINLATTICE_H */
