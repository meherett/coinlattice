/*
 * Self-test for the coinlattice C API: round trips, determinism and rejection
 * of tampered inputs, for every algorithm. Known-answer tests against the
 * NIST ACVP vectors live in the Python test suite.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "coinlattice.h"

static int failures = 0;

#define CHECK(cond)                                                \
  do                                                               \
  {                                                                \
    if (!(cond))                                                   \
    {                                                              \
      printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);     \
      failures++;                                                  \
    }                                                              \
  } while (0)

static void fill(uint8_t *buf, size_t len, uint8_t start)
{
  size_t i;
  for (i = 0; i < len; i++)
  {
    buf[i] = (uint8_t)(start + i * 7u);
  }
}

static void test_kem(int alg)
{
  static uint8_t pk[COINLATTICE_KEM_MAX_PUBLIC_KEY_BYTES], pk2[COINLATTICE_KEM_MAX_PUBLIC_KEY_BYTES];
  static uint8_t sk[COINLATTICE_KEM_MAX_SECRET_KEY_BYTES], sk2[COINLATTICE_KEM_MAX_SECRET_KEY_BYTES];
  static uint8_t ct[COINLATTICE_KEM_MAX_CIPHERTEXT_BYTES];
  uint8_t seed[COINLATTICE_KEM_SEED_BYTES], coins[COINLATTICE_KEM_COINS_BYTES];
  uint8_t ss1[COINLATTICE_KEM_SHARED_SECRET_BYTES], ss2[COINLATTICE_KEM_SHARED_SECRET_BYTES];
  size_t pk_len = coinlattice_kem_public_key_bytes(alg);
  size_t sk_len = coinlattice_kem_secret_key_bytes(alg);
  size_t ct_len = coinlattice_kem_ciphertext_bytes(alg);

  printf("%s\n", coinlattice_kem_name(alg));
  CHECK(pk_len != 0 && sk_len != 0 && ct_len != 0);
  fill(seed, sizeof(seed), 1);
  fill(coins, sizeof(coins), 2);

  CHECK(coinlattice_kem_keypair(alg, pk, sk, seed) == COINLATTICE_OK);
  CHECK(coinlattice_kem_keypair(alg, pk2, sk2, seed) == COINLATTICE_OK);
  CHECK(memcmp(pk, pk2, pk_len) == 0 && memcmp(sk, sk2, sk_len) == 0);

  CHECK(coinlattice_kem_encaps(alg, ct, ss1, pk, coins) == COINLATTICE_OK);
  CHECK(coinlattice_kem_decaps(alg, ss2, ct, sk) == COINLATTICE_OK);
  CHECK(memcmp(ss1, ss2, sizeof(ss1)) == 0);

  /* implicit rejection: a tampered ciphertext gives a different secret */
  ct[0] ^= 1;
  CHECK(coinlattice_kem_decaps(alg, ss2, ct, sk) == COINLATTICE_OK);
  CHECK(memcmp(ss1, ss2, sizeof(ss1)) != 0);

  /* a public key with out-of-range coefficients must be rejected */
  memset(pk2, 0xff, pk_len);
  CHECK(coinlattice_kem_encaps(alg, ct, ss1, pk2, coins) == COINLATTICE_ERR_INVALID_KEY);

  CHECK(coinlattice_kem_keypair(alg, NULL, sk, seed) == COINLATTICE_ERR_INVALID_ARG);
}

static void test_sig(int alg)
{
  static uint8_t pk[COINLATTICE_SIG_MAX_PUBLIC_KEY_BYTES], pk2[COINLATTICE_SIG_MAX_PUBLIC_KEY_BYTES];
  static uint8_t sk[COINLATTICE_SIG_MAX_SECRET_KEY_BYTES], sk2[COINLATTICE_SIG_MAX_SECRET_KEY_BYTES];
  static uint8_t sig[COINLATTICE_SIG_MAX_SIGNATURE_BYTES], sig2[COINLATTICE_SIG_MAX_SIGNATURE_BYTES];
  uint8_t seed[COINLATTICE_SIG_MAX_SEED_BYTES], rnd[COINLATTICE_SIG_MAX_RANDOM_BYTES];
  static const uint8_t msg[] = "coinlattice self-test message";
  static const uint8_t ctx[] = "ctx";
  size_t pk_len = coinlattice_sig_public_key_bytes(alg);
  size_t sk_len = coinlattice_sig_secret_key_bytes(alg);
  size_t sig_len = coinlattice_sig_signature_bytes(alg);
  size_t seed_len = coinlattice_sig_seed_bytes(alg);
  size_t rnd_len = coinlattice_sig_random_bytes(alg);

  printf("%s\n", coinlattice_sig_name(alg));
  CHECK(pk_len != 0 && sk_len != 0 && sig_len != 0);
  CHECK(pk_len <= sizeof(pk) && sk_len <= sizeof(sk) && sig_len <= sizeof(sig));
  CHECK(seed_len != 0 && seed_len <= sizeof(seed));
  CHECK(rnd_len != 0 && rnd_len <= sizeof(rnd));
  fill(seed, sizeof(seed), 3);
  fill(rnd, sizeof(rnd), 4);

  CHECK(coinlattice_sig_keypair(alg, pk, sk, seed) == COINLATTICE_OK);
  CHECK(coinlattice_sig_keypair(alg, pk2, sk2, seed) == COINLATTICE_OK);
  CHECK(memcmp(pk, pk2, pk_len) == 0 && memcmp(sk, sk2, sk_len) == 0);

  /* deterministic variant is reproducible */
  CHECK(coinlattice_sig_sign(alg, sig, msg, sizeof(msg), ctx, sizeof(ctx), sk, NULL) == COINLATTICE_OK);
  CHECK(coinlattice_sig_sign(alg, sig2, msg, sizeof(msg), ctx, sizeof(ctx), sk, NULL) == COINLATTICE_OK);
  CHECK(memcmp(sig, sig2, sig_len) == 0);
  CHECK(coinlattice_sig_verify(alg, sig, sig_len, msg, sizeof(msg), ctx, sizeof(ctx), pk) == COINLATTICE_OK);

  /* wrong context, wrong message, wrong length, tampered signature */
  CHECK(coinlattice_sig_verify(alg, sig, sig_len, msg, sizeof(msg), NULL, 0, pk) == COINLATTICE_ERR_INVALID_SIGNATURE);
  CHECK(coinlattice_sig_verify(alg, sig, sig_len, msg, sizeof(msg) - 1, ctx, sizeof(ctx), pk) == COINLATTICE_ERR_INVALID_SIGNATURE);
  CHECK(coinlattice_sig_verify(alg, sig, sig_len - 1, msg, sizeof(msg), ctx, sizeof(ctx), pk) == COINLATTICE_ERR_INVALID_SIGNATURE);
  sig[sig_len / 2] ^= 1;
  CHECK(coinlattice_sig_verify(alg, sig, sig_len, msg, sizeof(msg), ctx, sizeof(ctx), pk) == COINLATTICE_ERR_INVALID_SIGNATURE);

  /* hedged variant differs from the deterministic one and verifies */
  CHECK(coinlattice_sig_sign(alg, sig, msg, sizeof(msg), NULL, 0, sk, rnd) == COINLATTICE_OK);
  CHECK(coinlattice_sig_sign(alg, sig2, msg, sizeof(msg), NULL, 0, sk, NULL) == COINLATTICE_OK);
  CHECK(memcmp(sig, sig2, sig_len) != 0);
  CHECK(coinlattice_sig_verify(alg, sig, sig_len, msg, sizeof(msg), NULL, 0, pk) == COINLATTICE_OK);

  /* empty message */
  CHECK(coinlattice_sig_sign(alg, sig, NULL, 0, NULL, 0, sk, NULL) == COINLATTICE_OK);
  CHECK(coinlattice_sig_verify(alg, sig, sig_len, NULL, 0, NULL, 0, pk) == COINLATTICE_OK);

  /* context longer than 255 bytes is refused */
  CHECK(coinlattice_sig_sign(alg, sig, msg, sizeof(msg), sig2, 256, sk, NULL) == COINLATTICE_ERR_INVALID_ARG);
}

/* Falcon: no context, no deterministic variant, variable-length compressed form. */
static void test_falcon(int alg)
{
  static uint8_t pk[COINLATTICE_SIG_MAX_PUBLIC_KEY_BYTES], pk2[COINLATTICE_SIG_MAX_PUBLIC_KEY_BYTES];
  static uint8_t sk[COINLATTICE_SIG_MAX_SECRET_KEY_BYTES], sk2[COINLATTICE_SIG_MAX_SECRET_KEY_BYTES];
  static uint8_t sig[COINLATTICE_SIG_MAX_SIGNATURE_BYTES], sig2[COINLATTICE_SIG_MAX_SIGNATURE_BYTES];
  uint8_t seed[COINLATTICE_SIG_MAX_SEED_BYTES], rnd[COINLATTICE_SIG_MAX_RANDOM_BYTES];
  static const uint8_t msg[] = "coinlattice self-test message";
  static const uint8_t ctx[] = "ctx";
  size_t pk_len = coinlattice_sig_public_key_bytes(alg);
  size_t sk_len = coinlattice_sig_secret_key_bytes(alg);
  size_t sig_len = coinlattice_sig_signature_bytes(alg);
  size_t short_len;

  printf("%s\n", coinlattice_sig_name(alg));
  CHECK(pk_len != 0 && pk_len <= sizeof(pk) && sk_len != 0 && sk_len <= sizeof(sk));
  CHECK(sig_len != 0 && sig_len <= sizeof(sig));
  CHECK(coinlattice_sig_seed_bytes(alg) == 48 && coinlattice_sig_random_bytes(alg) == 48);
  fill(seed, sizeof(seed), 3);
  fill(rnd, sizeof(rnd), 4);

  CHECK(coinlattice_sig_keypair(alg, pk, sk, seed) == COINLATTICE_OK);
  CHECK(coinlattice_sig_keypair(alg, pk2, sk2, seed) == COINLATTICE_OK);
  CHECK(memcmp(pk, pk2, pk_len) == 0 && memcmp(sk, sk2, sk_len) == 0);

  /* the same randomness gives the same signature */
  CHECK(coinlattice_sig_sign(alg, sig, msg, sizeof(msg), NULL, 0, sk, rnd) == COINLATTICE_OK);
  CHECK(coinlattice_sig_sign(alg, sig2, msg, sizeof(msg), NULL, 0, sk, rnd) == COINLATTICE_OK);
  CHECK(memcmp(sig, sig2, sig_len) == 0);
  CHECK(coinlattice_sig_verify(alg, sig, sig_len, msg, sizeof(msg), NULL, 0, pk) == COINLATTICE_OK);

  /* without the trailing zeros (compressed format) it still verifies */
  short_len = sig_len;
  while (short_len > 41 && sig[short_len - 1] == 0)
  {
    short_len--;
  }
  CHECK(coinlattice_sig_verify(alg, sig, short_len, msg, sizeof(msg), NULL, 0, pk) == COINLATTICE_OK);

  /* wrong message, wrong length, tampered signature */
  CHECK(coinlattice_sig_verify(alg, sig, sig_len, msg, sizeof(msg) - 1, NULL, 0, pk) == COINLATTICE_ERR_INVALID_SIGNATURE);
  CHECK(coinlattice_sig_verify(alg, sig, short_len - 1, msg, sizeof(msg), NULL, 0, pk) == COINLATTICE_ERR_INVALID_SIGNATURE);
  CHECK(coinlattice_sig_verify(alg, sig, 0, msg, sizeof(msg), NULL, 0, pk) == COINLATTICE_ERR_INVALID_SIGNATURE);
  sig[sig_len / 2] ^= 1;
  CHECK(coinlattice_sig_verify(alg, sig, sig_len, msg, sizeof(msg), NULL, 0, pk) == COINLATTICE_ERR_INVALID_SIGNATURE);

  /* other randomness gives another valid signature */
  rnd[0] ^= 1;
  CHECK(coinlattice_sig_sign(alg, sig, msg, sizeof(msg), NULL, 0, sk, rnd) == COINLATTICE_OK);
  CHECK(memcmp(sig, sig2, sig_len) != 0);
  CHECK(coinlattice_sig_verify(alg, sig, sig_len, msg, sizeof(msg), NULL, 0, pk) == COINLATTICE_OK);

  /* empty message */
  CHECK(coinlattice_sig_sign(alg, sig, NULL, 0, NULL, 0, sk, rnd) == COINLATTICE_OK);
  CHECK(coinlattice_sig_verify(alg, sig, sig_len, NULL, 0, NULL, 0, pk) == COINLATTICE_OK);

  /* no context, no deterministic variant, wrong key type */
  CHECK(coinlattice_sig_sign(alg, sig, msg, sizeof(msg), ctx, sizeof(ctx), sk, rnd) == COINLATTICE_ERR_INVALID_ARG);
  CHECK(coinlattice_sig_sign(alg, sig, msg, sizeof(msg), NULL, 0, sk, NULL) == COINLATTICE_ERR_INVALID_ARG);
  CHECK(coinlattice_sig_verify(alg, sig, sig_len, NULL, 0, ctx, sizeof(ctx), pk) == COINLATTICE_ERR_INVALID_ARG);
  sk[0] ^= 1;
  CHECK(coinlattice_sig_sign(alg, sig, msg, sizeof(msg), NULL, 0, sk, rnd) == COINLATTICE_ERR_INVALID_KEY);
  pk[0] ^= 1;
  CHECK(coinlattice_sig_verify(alg, sig, sig_len, NULL, 0, NULL, 0, pk) == COINLATTICE_ERR_INVALID_SIGNATURE);
}

int main(void)
{
  static const int kems[] = {COINLATTICE_ML_KEM_512, COINLATTICE_ML_KEM_768, COINLATTICE_ML_KEM_1024};
  static const int sigs[] = {
      COINLATTICE_ML_DSA_44,          COINLATTICE_ML_DSA_65,          COINLATTICE_ML_DSA_87,
      COINLATTICE_SLH_DSA_SHA2_128S,  COINLATTICE_SLH_DSA_SHA2_128F,  COINLATTICE_SLH_DSA_SHA2_192S,
      COINLATTICE_SLH_DSA_SHA2_192F,  COINLATTICE_SLH_DSA_SHA2_256S,  COINLATTICE_SLH_DSA_SHA2_256F,
      COINLATTICE_SLH_DSA_SHAKE_128S, COINLATTICE_SLH_DSA_SHAKE_128F, COINLATTICE_SLH_DSA_SHAKE_192S,
      COINLATTICE_SLH_DSA_SHAKE_192F, COINLATTICE_SLH_DSA_SHAKE_256S, COINLATTICE_SLH_DSA_SHAKE_256F};
  static const int falcons[] = {COINLATTICE_FALCON_512, COINLATTICE_FALCON_1024};
  size_t i;

  printf("coinlattice %s\n", coinlattice_version());
  for (i = 0; i < sizeof(kems) / sizeof(kems[0]); i++)
  {
    test_kem(kems[i]);
  }
  for (i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++)
  {
    test_sig(sigs[i]);
  }
  for (i = 0; i < sizeof(falcons) / sizeof(falcons[0]); i++)
  {
    test_falcon(falcons[i]);
  }

  CHECK(coinlattice_kem_name(99) == NULL && coinlattice_sig_name(99) == NULL);
  CHECK(coinlattice_kem_public_key_bytes(99) == 0 && coinlattice_sig_public_key_bytes(99) == 0 && coinlattice_sig_signature_bytes(99) == 0);
  CHECK(coinlattice_sig_seed_bytes(99) == 0 && coinlattice_sig_random_bytes(99) == 0);
  {
    uint8_t b[64] = {0};
    CHECK(coinlattice_sig_keypair(99, b, b, b) == COINLATTICE_ERR_INVALID_ALG);
    CHECK(coinlattice_kem_keypair(99, b, b, b) == COINLATTICE_ERR_INVALID_ALG);
    CHECK(coinlattice_sig_sign(99, b, b, 1, NULL, 0, b, NULL) == COINLATTICE_ERR_INVALID_ALG);
    CHECK(coinlattice_sig_verify(99, b, 1, b, 1, b, 0, b) == COINLATTICE_ERR_INVALID_ALG);
  }

  if (failures != 0)
  {
    printf("%d check(s) FAILED\n", failures);
    return EXIT_FAILURE;
  }
  printf("all checks passed\n");
  return EXIT_SUCCESS;
}
