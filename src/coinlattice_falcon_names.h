/*
 * Build settings for the vendored Falcon code (vendor/falcon), included
 * before every Falcon source file.
 *
 * - Every global symbol gets a coinlattice_ prefix. falcon.h declares
 *   shake256_init() and friends, which would clash with slhdsa-c's SHAKE
 *   functions (and with any other copy of Falcon in the same process).
 * - The operating system random sources are compiled out: coinlattice
 *   passes all randomness in, so Falcon never needs them.
 * - Floating point stays emulated with integers (FALCON_FPEMU in config.h),
 *   so key generation from a seed gives the same keys on every platform.
 */
#ifndef COINLATTICE_FALCON_NAMES_H
#define COINLATTICE_FALCON_NAMES_H

#define FALCON_PREFIX coinlattice_falcon_ref_inner

#define FALCON_RAND_GETENTROPY 0
#define FALCON_RAND_URANDOM 0
#define FALCON_RAND_WIN32 0

#define shake256_init coinlattice_falcon_ref_shake256_init
#define shake256_inject coinlattice_falcon_ref_shake256_inject
#define shake256_flip coinlattice_falcon_ref_shake256_flip
#define shake256_extract coinlattice_falcon_ref_shake256_extract
#define shake256_init_prng_from_seed coinlattice_falcon_ref_shake256_init_prng_from_seed
#define shake256_init_prng_from_system coinlattice_falcon_ref_shake256_init_prng_from_system
#define falcon_keygen_make coinlattice_falcon_ref_keygen_make
#define falcon_make_public coinlattice_falcon_ref_make_public
#define falcon_get_logn coinlattice_falcon_ref_get_logn
#define falcon_sign_start coinlattice_falcon_ref_sign_start
#define falcon_sign_dyn_finish coinlattice_falcon_ref_sign_dyn_finish
#define falcon_expand_privkey coinlattice_falcon_ref_expand_privkey
#define falcon_sign_tree_finish coinlattice_falcon_ref_sign_tree_finish
#define falcon_sign_dyn coinlattice_falcon_ref_sign_dyn
#define falcon_sign_tree coinlattice_falcon_ref_sign_tree
#define falcon_verify_start coinlattice_falcon_ref_verify_start
#define falcon_verify_finish coinlattice_falcon_ref_verify_finish
#define falcon_verify coinlattice_falcon_ref_verify

#endif /* COINLATTICE_FALCON_NAMES_H */
