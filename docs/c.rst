=====
C API
=====

The C library is the core of coinlattice; the Python package is a thin layer over it. The whole API is in
`include/coinlattice.h <https://github.com/meherett/coinlattice/blob/master/include/coinlattice.h>`_.

Building
========

Configure the build:

.. code-block:: console

    cmake -S . -B build

This produces a static and a shared ``coinlattice`` library:

.. code-block:: console

    cmake --build build

Run the C self-test:

.. code-block:: console

    ctest --test-dir build

The library exports only
``coinlattice_*`` symbols and never calls an operating system random source: seeds and randomness always come from the
caller.

Return codes
============

.. list-table::
   :widths: 45 10 45
   :header-rows: 1

   * - Code
     - Value
     - Meaning
   * - ``COINLATTICE_OK``
     - 0
     - success
   * - ``COINLATTICE_ERR_FAIL``
     - -1
     - internal failure
   * - ``COINLATTICE_ERR_INVALID_ALG``
     - -2
     - unknown algorithm
   * - ``COINLATTICE_ERR_INVALID_ARG``
     - -3
     - invalid argument, e.g. a NULL pointer or a context over 255 bytes
   * - ``COINLATTICE_ERR_INVALID_KEY``
     - -4
     - invalid key, e.g. an ML-KEM public key with out-of-range coefficients
   * - ``COINLATTICE_ERR_INVALID_SIGNATURE``
     - -5
     - the signature does not verify

ML-KEM
======

Algorithms: ``COINLATTICE_ML_KEM_512``, ``COINLATTICE_ML_KEM_768``, ``COINLATTICE_ML_KEM_1024``.

.. code-block:: c

    const char *coinlattice_kem_name(int alg);
    size_t coinlattice_kem_public_key_bytes(int alg);
    size_t coinlattice_kem_secret_key_bytes(int alg);
    size_t coinlattice_kem_ciphertext_bytes(int alg);

    /* seed: COINLATTICE_KEM_SEED_BYTES (64) bytes, d || z */
    int coinlattice_kem_keypair(int alg, uint8_t *pk, uint8_t *sk, const uint8_t *seed);

    /* coins: COINLATTICE_KEM_COINS_BYTES (32) bytes; ss: 32 bytes */
    int coinlattice_kem_encaps(int alg, uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins);
    int coinlattice_kem_decaps(int alg, uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

Example:

.. code-block:: c

    #include "coinlattice.h"

    uint8_t pk[COINLATTICE_KEM_MAX_PUBLIC_KEY_BYTES], sk[COINLATTICE_KEM_MAX_SECRET_KEY_BYTES];
    uint8_t ct[COINLATTICE_KEM_MAX_CIPHERTEXT_BYTES];
    uint8_t ss1[COINLATTICE_KEM_SHARED_SECRET_BYTES], ss2[COINLATTICE_KEM_SHARED_SECRET_BYTES];
    uint8_t seed[COINLATTICE_KEM_SEED_BYTES] = {0}, coins[COINLATTICE_KEM_COINS_BYTES] = {0};

    coinlattice_kem_keypair(COINLATTICE_ML_KEM_768, pk, sk, seed);
    coinlattice_kem_encaps(COINLATTICE_ML_KEM_768, ct, ss1, pk, coins);
    coinlattice_kem_decaps(COINLATTICE_ML_KEM_768, ss2, ct, sk);
    /* ss1 == ss2 */

Signatures
==========

Algorithms: ``COINLATTICE_ML_DSA_44``, ``COINLATTICE_ML_DSA_65``, ``COINLATTICE_ML_DSA_87``, the SLH-DSA sets
``COINLATTICE_SLH_DSA_SHA2_128S`` to ``COINLATTICE_SLH_DSA_SHA2_256F`` and ``COINLATTICE_SLH_DSA_SHAKE_128S`` to
``COINLATTICE_SLH_DSA_SHAKE_256F`` (``S`` small, ``F`` fast), and ``COINLATTICE_FALCON_512``,
``COINLATTICE_FALCON_1024``.

.. code-block:: c

    const char *coinlattice_sig_name(int alg);
    size_t coinlattice_sig_public_key_bytes(int alg);
    size_t coinlattice_sig_secret_key_bytes(int alg);
    size_t coinlattice_sig_signature_bytes(int alg);
    size_t coinlattice_sig_seed_bytes(int alg);    /* ML-DSA: 32 (xi); SLH-DSA: 3n (SK.seed || SK.prf || PK.seed); Falcon: 48 */
    size_t coinlattice_sig_random_bytes(int alg);  /* ML-DSA: 32 (rnd); SLH-DSA: n (addrnd); Falcon: 48 */

    int coinlattice_sig_keypair(int alg, uint8_t *pk, uint8_t *sk, const uint8_t *seed);

    /* rnd: coinlattice_sig_random_bytes(alg) bytes for the hedged variant, or NULL for the deterministic variant */
    int coinlattice_sig_sign(int alg, uint8_t *sig, const uint8_t *msg, size_t msg_len,
                             const uint8_t *ctx, size_t ctx_len, const uint8_t *sk, const uint8_t *rnd);
    int coinlattice_sig_verify(int alg, const uint8_t *sig, size_t sig_len, const uint8_t *msg, size_t msg_len,
                               const uint8_t *ctx, size_t ctx_len, const uint8_t *pk);

Example:

.. code-block:: c

    #include "coinlattice.h"

    uint8_t pk[COINLATTICE_SIG_MAX_PUBLIC_KEY_BYTES], sk[COINLATTICE_SIG_MAX_SECRET_KEY_BYTES];
    uint8_t sig[COINLATTICE_SIG_MAX_SIGNATURE_BYTES];
    uint8_t seed[COINLATTICE_SIG_MAX_SEED_BYTES] = {0};

    coinlattice_sig_keypair(COINLATTICE_ML_DSA_65, pk, sk, seed);
    coinlattice_sig_sign(COINLATTICE_ML_DSA_65, sig, msg, msg_len, NULL, 0, sk, NULL);
    coinlattice_sig_verify(COINLATTICE_ML_DSA_65, sig, coinlattice_sig_signature_bytes(COINLATTICE_ML_DSA_65),
                           msg, msg_len, NULL, 0, pk);

Falcon has no context string and no deterministic variant: ``ctx_len`` must be 0 and ``rnd`` must not be ``NULL``,
otherwise ``COINLATTICE_ERR_INVALID_ARG`` is returned. Signatures are in Falcon's padded format
(``coinlattice_sig_signature_bytes``, 666 or 1280 bytes); ``coinlattice_sig_verify`` also accepts the compressed
format, so ``sig_len`` may be shorter.
