/*
 * ML-KEM backend: all three parameter sets of mlkem-native built into this
 * single compilation unit, with every mlkem-native symbol kept static.
 */
#define MLK_CONFIG_FILE "coinlattice_mlkem_config.h"

/* API declarations for all three levels */
#define MLK_CONFIG_PARAMETER_SET 512
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H

#define MLK_CONFIG_PARAMETER_SET 768
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H

#define MLK_CONFIG_PARAMETER_SET 1024
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H

/* Implementation: level-independent code is included with the first level */
#define MLK_CONFIG_MULTILEVEL_WITH_SHARED
#define MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLK_CONFIG_PARAMETER_SET 512
#include "mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_CONFIG_MULTILEVEL_WITH_SHARED

#define MLK_CONFIG_MULTILEVEL_NO_SHARED
#define MLK_CONFIG_PARAMETER_SET 768
#include "mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

#define MLK_CONFIG_PARAMETER_SET 1024
#include "mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET

#include "coinlattice.h"

/*
 * The single-compilation-unit build above cleans up every mlkem-native macro
 * once it is done, so the few constants needed here are restated. They are
 * fixed by FIPS 203 and by mlkem_native.h respectively.
 */
#define COINLATTICE_MLK_ERR_INVALID_PK (-4)
#define COINLATTICE_MLK_ERR_INVALID_SK (-5)

static int coinlattice_mlkem_err(int rc)
{
  switch (rc)
  {
    case 0:
      return COINLATTICE_OK;
    case COINLATTICE_MLK_ERR_INVALID_PK:
    case COINLATTICE_MLK_ERR_INVALID_SK:
      return COINLATTICE_ERR_INVALID_KEY;
    default:
      return COINLATTICE_ERR_FAIL;
  }
}

const char *coinlattice_kem_name(int alg)
{
  switch (alg)
  {
    case COINLATTICE_ML_KEM_512:
      return "ML-KEM-512";
    case COINLATTICE_ML_KEM_768:
      return "ML-KEM-768";
    case COINLATTICE_ML_KEM_1024:
      return "ML-KEM-1024";
    default:
      return NULL;
  }
}

size_t coinlattice_kem_public_key_bytes(int alg)
{
  switch (alg)
  {
    case COINLATTICE_ML_KEM_512:
      return 800;
    case COINLATTICE_ML_KEM_768:
      return 1184;
    case COINLATTICE_ML_KEM_1024:
      return 1568;
    default:
      return 0;
  }
}

size_t coinlattice_kem_secret_key_bytes(int alg)
{
  switch (alg)
  {
    case COINLATTICE_ML_KEM_512:
      return 1632;
    case COINLATTICE_ML_KEM_768:
      return 2400;
    case COINLATTICE_ML_KEM_1024:
      return 3168;
    default:
      return 0;
  }
}

size_t coinlattice_kem_ciphertext_bytes(int alg)
{
  switch (alg)
  {
    case COINLATTICE_ML_KEM_512:
      return 768;
    case COINLATTICE_ML_KEM_768:
      return 1088;
    case COINLATTICE_ML_KEM_1024:
      return 1568;
    default:
      return 0;
  }
}

int coinlattice_kem_keypair(int alg, uint8_t *pk, uint8_t *sk,
                    const uint8_t seed[COINLATTICE_KEM_SEED_BYTES])
{
  if (pk == NULL || sk == NULL || seed == NULL)
  {
    return COINLATTICE_ERR_INVALID_ARG;
  }
  switch (alg)
  {
    case COINLATTICE_ML_KEM_512:
      return coinlattice_mlkem_err(coinlattice_mlkem512_keypair_derand(pk, sk, seed));
    case COINLATTICE_ML_KEM_768:
      return coinlattice_mlkem_err(coinlattice_mlkem768_keypair_derand(pk, sk, seed));
    case COINLATTICE_ML_KEM_1024:
      return coinlattice_mlkem_err(coinlattice_mlkem1024_keypair_derand(pk, sk, seed));
    default:
      return COINLATTICE_ERR_INVALID_ALG;
  }
}

int coinlattice_kem_encaps(int alg, uint8_t *ct,
                   uint8_t ss[COINLATTICE_KEM_SHARED_SECRET_BYTES], const uint8_t *pk,
                   const uint8_t coins[COINLATTICE_KEM_COINS_BYTES])
{
  if (ct == NULL || ss == NULL || pk == NULL || coins == NULL)
  {
    return COINLATTICE_ERR_INVALID_ARG;
  }
  switch (alg)
  {
    case COINLATTICE_ML_KEM_512:
      return coinlattice_mlkem_err(coinlattice_mlkem512_enc_derand(ct, ss, pk, coins));
    case COINLATTICE_ML_KEM_768:
      return coinlattice_mlkem_err(coinlattice_mlkem768_enc_derand(ct, ss, pk, coins));
    case COINLATTICE_ML_KEM_1024:
      return coinlattice_mlkem_err(coinlattice_mlkem1024_enc_derand(ct, ss, pk, coins));
    default:
      return COINLATTICE_ERR_INVALID_ALG;
  }
}

int coinlattice_kem_decaps(int alg, uint8_t ss[COINLATTICE_KEM_SHARED_SECRET_BYTES],
                   const uint8_t *ct, const uint8_t *sk)
{
  if (ss == NULL || ct == NULL || sk == NULL)
  {
    return COINLATTICE_ERR_INVALID_ARG;
  }
  switch (alg)
  {
    case COINLATTICE_ML_KEM_512:
      return coinlattice_mlkem_err(coinlattice_mlkem512_dec(ss, ct, sk));
    case COINLATTICE_ML_KEM_768:
      return coinlattice_mlkem_err(coinlattice_mlkem768_dec(ss, ct, sk));
    case COINLATTICE_ML_KEM_1024:
      return coinlattice_mlkem_err(coinlattice_mlkem1024_dec(ss, ct, sk));
    default:
      return COINLATTICE_ERR_INVALID_ALG;
  }
}
