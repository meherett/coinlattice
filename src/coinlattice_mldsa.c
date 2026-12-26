/*
 * ML-DSA backend: all three parameter sets of mldsa-native built into this
 * single compilation unit, with every mldsa-native symbol kept static.
 */
#define MLD_CONFIG_FILE "coinlattice_mldsa_config.h"

#define MLD_CONFIG_PARAMETER_SET 44
#include "mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H

#define MLD_CONFIG_PARAMETER_SET 65
#include "mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H

#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H

#define MLD_CONFIG_MULTILEVEL_WITH_SHARED
#define MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLD_CONFIG_PARAMETER_SET 44
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MULTILEVEL_WITH_SHARED

#define MLD_CONFIG_MULTILEVEL_NO_SHARED
#define MLD_CONFIG_PARAMETER_SET 65
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET

#include "coinlattice_internal.h"
#include "coinlattice.h"

/*
 * The single-compilation-unit build above cleans up every mldsa-native macro
 * once it is done, so the few constants needed here are restated from
 * mldsa_native.h.
 */
#define COINLATTICE_MLD_ERR_INVALID_SIGNATURE (-6)
#define COINLATTICE_MLD_ERR_INVALID_KEY (-7)
#define COINLATTICE_MLD_ERR_INVALID_ARG (-9)
#define COINLATTICE_MLD_PREHASH_NONE 0
#define COINLATTICE_MLD_RNDBYTES 32
#define COINLATTICE_MLD_DOMAIN_SEPARATION_MAX_BYTES (2 + 255 + 11 + 64)

static int coinlattice_mldsa_err(int rc)
{
  switch (rc)
  {
    case 0:
      return COINLATTICE_OK;
    case COINLATTICE_MLD_ERR_INVALID_SIGNATURE:
      return COINLATTICE_ERR_INVALID_SIGNATURE;
    case COINLATTICE_MLD_ERR_INVALID_KEY:
      return COINLATTICE_ERR_INVALID_KEY;
    case COINLATTICE_MLD_ERR_INVALID_ARG:
      return COINLATTICE_ERR_INVALID_ARG;
    default:
      return COINLATTICE_ERR_FAIL;
  }
}

int coinlattice_mldsa_keypair(int level, uint8_t *pk, uint8_t *sk, const uint8_t *seed)
{
  switch (level)
  {
    case 44:
      return coinlattice_mldsa_err(coinlattice_mldsa44_keypair_internal(pk, sk, seed));
    case 65:
      return coinlattice_mldsa_err(coinlattice_mldsa65_keypair_internal(pk, sk, seed));
    case 87:
      return coinlattice_mldsa_err(coinlattice_mldsa87_keypair_internal(pk, sk, seed));
    default:
      return COINLATTICE_ERR_INVALID_ALG;
  }
}

int coinlattice_mldsa_sign(int level, uint8_t *sig, const uint8_t *msg, size_t msg_len,
                   const uint8_t *ctx, size_t ctx_len, const uint8_t *sk,
                   const uint8_t *rnd)
{
  static const uint8_t zero_rnd[COINLATTICE_MLD_RNDBYTES] = {0};
  uint8_t pre[COINLATTICE_MLD_DOMAIN_SEPARATION_MAX_BYTES];
  size_t pre_len;
  int rc;

  if (rnd == NULL)
  {
    rnd = zero_rnd; /* deterministic variant, FIPS 204 Algorithm 2 */
  }

  switch (level)
  {
    case 44:
      pre_len = coinlattice_mldsa44_prepare_domain_separation_prefix(
          pre, NULL, 0, ctx, ctx_len, COINLATTICE_MLD_PREHASH_NONE);
      if (pre_len == 0)
      {
        return COINLATTICE_ERR_INVALID_ARG;
      }
      rc = coinlattice_mldsa44_signature_internal(sig, msg, msg_len, pre, pre_len, rnd,
                                          sk, 0);
      break;
    case 65:
      pre_len = coinlattice_mldsa65_prepare_domain_separation_prefix(
          pre, NULL, 0, ctx, ctx_len, COINLATTICE_MLD_PREHASH_NONE);
      if (pre_len == 0)
      {
        return COINLATTICE_ERR_INVALID_ARG;
      }
      rc = coinlattice_mldsa65_signature_internal(sig, msg, msg_len, pre, pre_len, rnd,
                                          sk, 0);
      break;
    case 87:
      pre_len = coinlattice_mldsa87_prepare_domain_separation_prefix(
          pre, NULL, 0, ctx, ctx_len, COINLATTICE_MLD_PREHASH_NONE);
      if (pre_len == 0)
      {
        return COINLATTICE_ERR_INVALID_ARG;
      }
      rc = coinlattice_mldsa87_signature_internal(sig, msg, msg_len, pre, pre_len, rnd,
                                          sk, 0);
      break;
    default:
      return COINLATTICE_ERR_INVALID_ALG;
  }
  return coinlattice_mldsa_err(rc);
}

int coinlattice_mldsa_verify(int level, const uint8_t *sig, const uint8_t *msg,
                     size_t msg_len, const uint8_t *ctx, size_t ctx_len,
                     const uint8_t *pk)
{
  switch (level)
  {
    case 44:
      return coinlattice_mldsa_err(
          coinlattice_mldsa44_verify(sig, msg, msg_len, ctx, ctx_len, pk));
    case 65:
      return coinlattice_mldsa_err(
          coinlattice_mldsa65_verify(sig, msg, msg_len, ctx, ctx_len, pk));
    case 87:
      return coinlattice_mldsa_err(
          coinlattice_mldsa87_verify(sig, msg, msg_len, ctx, ctx_len, pk));
    default:
      return COINLATTICE_ERR_INVALID_ALG;
  }
}
