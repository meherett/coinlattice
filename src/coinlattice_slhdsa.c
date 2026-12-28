/* SLH-DSA backend: thin dispatch onto slhdsa-c. */
#include "coinlattice_internal.h"
#include "coinlattice.h"
#include "slh_dsa.h"

static const slh_param_t *coinlattice_slh_param(int alg)
{
  switch (alg)
  {
    case COINLATTICE_SLH_DSA_SHA2_128S:
      return &slh_dsa_sha2_128s;
    case COINLATTICE_SLH_DSA_SHA2_128F:
      return &slh_dsa_sha2_128f;
    case COINLATTICE_SLH_DSA_SHA2_192S:
      return &slh_dsa_sha2_192s;
    case COINLATTICE_SLH_DSA_SHA2_192F:
      return &slh_dsa_sha2_192f;
    case COINLATTICE_SLH_DSA_SHA2_256S:
      return &slh_dsa_sha2_256s;
    case COINLATTICE_SLH_DSA_SHA2_256F:
      return &slh_dsa_sha2_256f;
    case COINLATTICE_SLH_DSA_SHAKE_128S:
      return &slh_dsa_shake_128s;
    case COINLATTICE_SLH_DSA_SHAKE_128F:
      return &slh_dsa_shake_128f;
    case COINLATTICE_SLH_DSA_SHAKE_192S:
      return &slh_dsa_shake_192s;
    case COINLATTICE_SLH_DSA_SHAKE_192F:
      return &slh_dsa_shake_192f;
    case COINLATTICE_SLH_DSA_SHAKE_256S:
      return &slh_dsa_shake_256s;
    case COINLATTICE_SLH_DSA_SHAKE_256F:
      return &slh_dsa_shake_256f;
    default:
      return NULL;
  }
}

size_t coinlattice_slh_pk_bytes(int alg)
{
  const slh_param_t *prm = coinlattice_slh_param(alg);
  return prm == NULL ? 0 : slh_pk_sz(prm);
}

size_t coinlattice_slh_sk_bytes(int alg)
{
  const slh_param_t *prm = coinlattice_slh_param(alg);
  return prm == NULL ? 0 : slh_sk_sz(prm);
}

size_t coinlattice_slh_sig_bytes(int alg)
{
  const slh_param_t *prm = coinlattice_slh_param(alg);
  return prm == NULL ? 0 : slh_sig_sz(prm);
}

const char *coinlattice_slh_name(int alg)
{
  const slh_param_t *prm = coinlattice_slh_param(alg);
  return prm == NULL ? NULL : slh_alg_id(prm);
}

int coinlattice_slh_keypair(int alg, uint8_t *pk, uint8_t *sk, const uint8_t *seed)
{
  const slh_param_t *prm = coinlattice_slh_param(alg);
  size_t n;

  if (prm == NULL)
  {
    return COINLATTICE_ERR_INVALID_ALG;
  }
  n = slh_pk_sz(prm) / 2;
  /* seed = SK.seed || SK.prf || PK.seed */
  if (slh_keygen_internal(sk, pk, seed, seed + n, seed + 2 * n, prm) != 0)
  {
    return COINLATTICE_ERR_FAIL;
  }
  return COINLATTICE_OK;
}

int coinlattice_slh_sign(int alg, uint8_t *sig, const uint8_t *msg, size_t msg_len,
                 const uint8_t *ctx, size_t ctx_len, const uint8_t *sk,
                 const uint8_t *rnd)
{
  const slh_param_t *prm = coinlattice_slh_param(alg);

  if (prm == NULL)
  {
    return COINLATTICE_ERR_INVALID_ALG;
  }
  /* rnd == NULL selects the deterministic variant (opt_rand = PK.seed) */
  if (slh_sign(sig, msg, msg_len, ctx, ctx_len, sk, rnd, prm) !=
      slh_sig_sz(prm))
  {
    return COINLATTICE_ERR_FAIL;
  }
  return COINLATTICE_OK;
}

int coinlattice_slh_verify(int alg, const uint8_t *sig, size_t sig_len,
                   const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
                   size_t ctx_len, const uint8_t *pk)
{
  const slh_param_t *prm = coinlattice_slh_param(alg);

  if (prm == NULL)
  {
    return COINLATTICE_ERR_INVALID_ALG;
  }
  if (slh_verify(msg, msg_len, sig, sig_len, ctx, ctx_len, pk, prm) != 1)
  {
    return COINLATTICE_ERR_INVALID_SIGNATURE;
  }
  return COINLATTICE_OK;
}
