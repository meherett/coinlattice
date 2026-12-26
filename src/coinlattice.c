/* Public signature API. */
#include "coinlattice.h"
#include "coinlattice_internal.h"

static const uint8_t coinlattice_empty[1] = {0};

const char *coinlattice_version(void) { return COINLATTICE_VERSION; }

/* Returns 44/65/87 for ML-DSA, 0 otherwise. */
static int coinlattice_mldsa_level(int alg)
{
  switch (alg)
  {
    case COINLATTICE_ML_DSA_44:
      return 44;
    case COINLATTICE_ML_DSA_65:
      return 65;
    case COINLATTICE_ML_DSA_87:
      return 87;
    default:
      return 0;
  }
}

const char *coinlattice_sig_name(int alg)
{
  switch (alg)
  {
    case COINLATTICE_ML_DSA_44:
      return "ML-DSA-44";
    case COINLATTICE_ML_DSA_65:
      return "ML-DSA-65";
    case COINLATTICE_ML_DSA_87:
      return "ML-DSA-87";
    default:
      return NULL;
  }
}

size_t coinlattice_sig_public_key_bytes(int alg)
{
  switch (alg)
  {
    case COINLATTICE_ML_DSA_44:
      return 1312;
    case COINLATTICE_ML_DSA_65:
      return 1952;
    case COINLATTICE_ML_DSA_87:
      return 2592;
    default:
      return 0;
  }
}

size_t coinlattice_sig_secret_key_bytes(int alg)
{
  switch (alg)
  {
    case COINLATTICE_ML_DSA_44:
      return 2560;
    case COINLATTICE_ML_DSA_65:
      return 4032;
    case COINLATTICE_ML_DSA_87:
      return 4896;
    default:
      return 0;
  }
}

size_t coinlattice_sig_signature_bytes(int alg)
{
  switch (alg)
  {
    case COINLATTICE_ML_DSA_44:
      return 2420;
    case COINLATTICE_ML_DSA_65:
      return 3309;
    case COINLATTICE_ML_DSA_87:
      return 4627;
    default:
      return 0;
  }
}

size_t coinlattice_sig_seed_bytes(int alg)
{
  if (coinlattice_mldsa_level(alg) != 0)
  {
    return 32;
  }
  return 0;
}

size_t coinlattice_sig_random_bytes(int alg)
{
  if (coinlattice_mldsa_level(alg) != 0)
  {
    return 32;
  }
  return 0;
}

int coinlattice_sig_keypair(int alg, uint8_t *pk, uint8_t *sk, const uint8_t *seed)
{
  int level = coinlattice_mldsa_level(alg);

  if (pk == NULL || sk == NULL || seed == NULL)
  {
    return COINLATTICE_ERR_INVALID_ARG;
  }
  if (level != 0)
  {
    return coinlattice_mldsa_keypair(level, pk, sk, seed);
  }
  return COINLATTICE_ERR_INVALID_ALG;
}

int coinlattice_sig_sign(int alg, uint8_t *sig, const uint8_t *msg, size_t msg_len,
                 const uint8_t *ctx, size_t ctx_len, const uint8_t *sk,
                 const uint8_t *rnd)
{
  int level = coinlattice_mldsa_level(alg);

  if (sig == NULL || sk == NULL || (msg == NULL && msg_len != 0) ||
      (ctx == NULL && ctx_len != 0) || ctx_len > COINLATTICE_SIG_MAX_CONTEXT_BYTES)
  {
    return COINLATTICE_ERR_INVALID_ARG;
  }
  if (msg == NULL)
  {
    msg = coinlattice_empty;
  }
  if (ctx == NULL)
  {
    ctx = coinlattice_empty;
  }
  if (level != 0)
  {
    return coinlattice_mldsa_sign(level, sig, msg, msg_len, ctx, ctx_len, sk, rnd);
  }
  return COINLATTICE_ERR_INVALID_ALG;
}

int coinlattice_sig_verify(int alg, const uint8_t *sig, size_t sig_len,
                   const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
                   size_t ctx_len, const uint8_t *pk)
{
  int level = coinlattice_mldsa_level(alg);
  size_t expected = coinlattice_sig_signature_bytes(alg);

  if (expected == 0)
  {
    return COINLATTICE_ERR_INVALID_ALG;
  }
  if (sig == NULL || pk == NULL || (msg == NULL && msg_len != 0) ||
      (ctx == NULL && ctx_len != 0))
  {
    return COINLATTICE_ERR_INVALID_ARG;
  }
  if (sig_len != expected || ctx_len > COINLATTICE_SIG_MAX_CONTEXT_BYTES)
  {
    return COINLATTICE_ERR_INVALID_SIGNATURE;
  }
  if (msg == NULL)
  {
    msg = coinlattice_empty;
  }
  if (ctx == NULL)
  {
    ctx = coinlattice_empty;
  }
  if (level != 0)
  {
    return coinlattice_mldsa_verify(level, sig, msg, msg_len, ctx, ctx_len, pk);
  }
  return COINLATTICE_ERR_INVALID_ALG;
}
