"""cffi build script: compiles the coinlattice C library into the extension
module ``coinlattice._coinlattice``. Run through setup.py (``cffi_modules``)."""

import os
import sys

from cffi import FFI

ffi = FFI()

ffi.cdef(
    """
    const char *coinlattice_version(void);

    const char *coinlattice_kem_name(int alg);
    size_t coinlattice_kem_public_key_bytes(int alg);
    size_t coinlattice_kem_secret_key_bytes(int alg);
    size_t coinlattice_kem_ciphertext_bytes(int alg);
    int coinlattice_kem_keypair(int alg, uint8_t *pk, uint8_t *sk, const uint8_t *seed);
    int coinlattice_kem_encaps(int alg, uint8_t *ct, uint8_t *ss, const uint8_t *pk,
                       const uint8_t *coins);
    int coinlattice_kem_decaps(int alg, uint8_t *ss, const uint8_t *ct,
                       const uint8_t *sk);

    const char *coinlattice_sig_name(int alg);
    size_t coinlattice_sig_public_key_bytes(int alg);
    size_t coinlattice_sig_secret_key_bytes(int alg);
    size_t coinlattice_sig_signature_bytes(int alg);
    size_t coinlattice_sig_seed_bytes(int alg);
    size_t coinlattice_sig_random_bytes(int alg);
    int coinlattice_sig_keypair(int alg, uint8_t *pk, uint8_t *sk, const uint8_t *seed);
    int coinlattice_sig_sign(int alg, uint8_t *sig, const uint8_t *msg, size_t msg_len,
                     const uint8_t *ctx, size_t ctx_len, const uint8_t *sk,
                     const uint8_t *rnd);
    int coinlattice_sig_verify(int alg, const uint8_t *sig, size_t sig_len,
                       const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
                       size_t ctx_len, const uint8_t *pk);
    """
)

# Paths are relative to the project root, where setup.py runs.
SOURCES = [
    "src/coinlattice.c",
    "src/coinlattice_mlkem.c",
    "src/coinlattice_mldsa.c",
    "src/coinlattice_slhdsa.c",
    "src/coinlattice_falcon.c",
    "src/falcon/falcon_codec.c",
    "src/falcon/falcon_common.c",
    "src/falcon/falcon_falcon.c",
    "src/falcon/falcon_fft.c",
    "src/falcon/falcon_fpr.c",
    "src/falcon/falcon_keygen.c",
    "src/falcon/falcon_rng.c",
    "src/falcon/falcon_shake.c",
    "src/falcon/falcon_sign.c",
    "src/falcon/falcon_vrfy.c",
    "vendor/slhdsa-c/slh_dsa.c",
    "vendor/slhdsa-c/slh_sha2.c",
    "vendor/slhdsa-c/slh_shake.c",
    "vendor/slhdsa-c/sha2_256.c",
    "vendor/slhdsa-c/sha2_512.c",
    "vendor/slhdsa-c/sha3_api.c",
    "vendor/slhdsa-c/sha3_f1600.c",
]

INCLUDE_DIRS = [
    "include",
    "src",
    "vendor/mlkem-native/mlkem",
    "vendor/mldsa-native/mldsa",
    "vendor/slhdsa-c",
    "vendor/falcon",
]

if sys.platform == "win32" and "GCC" not in sys.version:
    extra_compile_args = ["/O2"]
else:
    extra_compile_args = ["-O3", "-std=c99", "-Wno-unused-function"]

ffi.set_source(
    "coinlattice._coinlattice",
    '#include "coinlattice.h"',
    sources=SOURCES,
    include_dirs=INCLUDE_DIRS,
    define_macros=[("COINLATTICE_STATIC", None)],
    extra_compile_args=extra_compile_args,
)

if __name__ == "__main__":
    os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    ffi.compile(verbose=True)
