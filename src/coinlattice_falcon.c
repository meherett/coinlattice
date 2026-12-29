/* Falcon backend: Falcon-512 and Falcon-1024 (round 3) on vendor/falcon. */
#include <stdlib.h>
#include <string.h>

#include "coinlattice_internal.h"
#include "coinlattice.h"
#include "coinlattice_falcon_names.h"
#include "falcon.h"

/* log2 of the degree: 9 for Falcon-512, 10 for Falcon-1024, 0 otherwise. */
static unsigned coinlattice_falcon_logn(int alg)
{
  switch (alg)
  {
    case COINLATTICE_FALCON_512:
      return 9;
    case COINLATTICE_FALCON_1024:
      return 10;
    default:
      return 0;
  }
}

/* Clear and free a heap buffer that held secret data. */
static void coinlattice_falcon_free(void *buf, size_t len)
{
  volatile uint8_t *p = (volatile uint8_t *)buf;
  size_t i;

  if (buf == NULL)
  {
    return;
  }
  for (i = 0; i < len; i++)
  {
    p[i] = 0;
  }
  free(buf);
}

static void coinlattice_falcon_wipe(shake256_context *rng)
{
  volatile uint8_t *p = (volatile uint8_t *)rng;
  size_t i;

  for (i = 0; i < sizeof(*rng); i++)
  {
    p[i] = 0;
  }
}

int coinlattice_falcon_is(int alg)
{
  return coinlattice_falcon_logn(alg) != 0;
}

const char *coinlattice_falcon_name(int alg)
{
  switch (alg)
  {
    case COINLATTICE_FALCON_512:
      return "Falcon-512";
    case COINLATTICE_FALCON_1024:
      return "Falcon-1024";
    default:
      return NULL;
  }
}

size_t coinlattice_falcon_pk_bytes(int alg)
{
  unsigned logn = coinlattice_falcon_logn(alg);
  return logn == 0 ? 0 : FALCON_PUBKEY_SIZE(logn);
}

size_t coinlattice_falcon_sk_bytes(int alg)
{
  unsigned logn = coinlattice_falcon_logn(alg);
  return logn == 0 ? 0 : FALCON_PRIVKEY_SIZE(logn);
}

size_t coinlattice_falcon_sig_bytes(int alg)
{
  unsigned logn = coinlattice_falcon_logn(alg);
  return logn == 0 ? 0 : FALCON_SIG_PADDED_SIZE(logn);
}

int coinlattice_falcon_keypair(int alg, uint8_t *pk, uint8_t *sk, const uint8_t *seed)
{
  unsigned logn = coinlattice_falcon_logn(alg);
  shake256_context rng;
  size_t tmp_len;
  void *tmp;
  int r;

  if (logn == 0)
  {
    return COINLATTICE_ERR_INVALID_ALG;
  }
  tmp_len = FALCON_TMPSIZE_KEYGEN(logn);
  tmp = malloc(tmp_len);
  if (tmp == NULL)
  {
    return COINLATTICE_ERR_FAIL;
  }
  /* The seed drives a SHAKE256 generator, as in the reference keygen. */
  shake256_init_prng_from_seed(&rng, seed, COINLATTICE_FALCON_SEED_BYTES);
  r = falcon_keygen_make(&rng, logn, sk, FALCON_PRIVKEY_SIZE(logn), pk,
                         FALCON_PUBKEY_SIZE(logn), tmp, tmp_len);
  coinlattice_falcon_wipe(&rng);
  coinlattice_falcon_free(tmp, tmp_len);
  return r == 0 ? COINLATTICE_OK : COINLATTICE_ERR_FAIL;
}

int coinlattice_falcon_sign(int alg, uint8_t *sig, const uint8_t *msg, size_t msg_len,
                            size_t ctx_len, const uint8_t *sk, const uint8_t *rnd)
{
  unsigned logn = coinlattice_falcon_logn(alg);
  shake256_context rng;
  size_t tmp_len, sig_len;
  void *tmp;
  int r;

  if (logn == 0)
  {
    return COINLATTICE_ERR_INVALID_ALG;
  }
  /* Falcon has no context string and no deterministic variant. */
  if (ctx_len != 0 || rnd == NULL)
  {
    return COINLATTICE_ERR_INVALID_ARG;
  }
  if (sk[0] != (uint8_t)(0x50 + logn))
  {
    return COINLATTICE_ERR_INVALID_KEY;
  }
  tmp_len = FALCON_TMPSIZE_SIGNDYN(logn);
  tmp = malloc(tmp_len);
  if (tmp == NULL)
  {
    return COINLATTICE_ERR_FAIL;
  }
  shake256_init_prng_from_seed(&rng, rnd, COINLATTICE_FALCON_RANDOM_BYTES);
  sig_len = FALCON_SIG_PADDED_SIZE(logn);
  r = falcon_sign_dyn(&rng, sig, &sig_len, FALCON_SIG_PADDED, sk,
                      FALCON_PRIVKEY_SIZE(logn), msg, msg_len, tmp, tmp_len);
  coinlattice_falcon_wipe(&rng);
  coinlattice_falcon_free(tmp, tmp_len);
  if (r == FALCON_ERR_FORMAT)
  {
    return COINLATTICE_ERR_INVALID_KEY;
  }
  return r == 0 ? COINLATTICE_OK : COINLATTICE_ERR_FAIL;
}

int coinlattice_falcon_verify(int alg, const uint8_t *sig, size_t sig_len,
                              const uint8_t *msg, size_t msg_len, size_t ctx_len,
                              const uint8_t *pk)
{
  unsigned logn = coinlattice_falcon_logn(alg);
  size_t tmp_len;
  void *tmp;
  int r;

  if (logn == 0)
  {
    return COINLATTICE_ERR_INVALID_ALG;
  }
  if (ctx_len != 0)
  {
    return COINLATTICE_ERR_INVALID_ARG;
  }
  /* The key must be for this degree; Falcon would otherwise take logn from it. */
  if (pk[0] != (uint8_t)logn)
  {
    return COINLATTICE_ERR_INVALID_SIGNATURE;
  }
  tmp_len = FALCON_TMPSIZE_VERIFY(logn);
  tmp = malloc(tmp_len);
  if (tmp == NULL)
  {
    return COINLATTICE_ERR_FAIL;
  }
  /* sig_type 0 accepts the compressed, padded and constant-time formats. */
  r = falcon_verify(sig, sig_len, 0, pk, FALCON_PUBKEY_SIZE(logn), msg, msg_len,
                    tmp, tmp_len);
  free(tmp);
  if (r == FALCON_ERR_SIZE || r == FALCON_ERR_BADARG || r == FALCON_ERR_RANDOM)
  {
    return COINLATTICE_ERR_FAIL;
  }
  return r == 0 ? COINLATTICE_OK : COINLATTICE_ERR_INVALID_SIGNATURE;
}
