# coinlattice

[![Build Status](https://img.shields.io/github/actions/workflow/status/meherett/coinlattice/build.yml)](https://github.com/meherett/coinlattice/actions/workflows/build.yml)
[![PyPI Version](https://img.shields.io/pypi/v/coinlattice.svg?color=blue)](https://pypi.org/project/coinlattice)
[![Documentation Status](https://readthedocs.org/projects/coinlattice/badge/?version=latest)](https://coinlattice.readthedocs.io)
[![PyPI License](https://img.shields.io/pypi/l/coinlattice?color=black)](https://pypi.org/project/coinlattice)
[![PyPI Python Version](https://img.shields.io/pypi/pyversions/coinlattice.svg)](https://pypi.org/project/coinlattice)

Post-quantum key generation, signatures and key encapsulation on a C core,
with a Python package on top.

> coinlattice is inspired by [coincurve](https://github.com/ofek/coincurve), the
> fast Python library for secp256k1: coincurve covers elliptic curves,
> coinlattice covers the NIST post-quantum standards: lattice-based ML-KEM and
> ML-DSA, and hash-based SLH-DSA.

| Standard | Algorithm | Parameter sets |
|----------|-----------|----------------|
| FIPS 203 | ML-KEM    | ML-KEM-512, ML-KEM-768, ML-KEM-1024 |
| FIPS 204 | ML-DSA    | ML-DSA-44, ML-DSA-65, ML-DSA-87 |
| FIPS 205 | SLH-DSA   | SLH-DSA-SHA2-128s/f, -192s/f, -256s/f and SLH-DSA-SHAKE-128s/f, -192s/f, -256s/f |

Everything is deterministic at the C level: seeds and randomness are passed
in by the caller, so the same seed gives the same key pair on every platform.

## Python

```console
pip install coinlattice
```

```python
import coinlattice

sig = coinlattice.ML_DSA_65
keys = sig.keypair(seed=bytes(32))         # same seed -> same key pair
signature = sig.sign(keys.secret_key, b"message", context=b"")
assert sig.verify(keys.public_key, b"message", signature)

kem = coinlattice.ML_KEM_768
keys = kem.keypair(seed=bytes(64))         # same seed -> same key pair
ciphertext, secret = kem.encaps(keys.public_key)
assert kem.decaps(keys.secret_key, ciphertext) == secret

slh = coinlattice.SLH_DSA_SHA2_128S
keys = slh.keypair(seed=bytes(48))         # SK.seed || SK.prf || PK.seed
signature = slh.sign(keys.secret_key, b"message")
assert slh.verify(keys.public_key, b"message", signature)

# Look up by standard name
coinlattice.get_signature("ML-DSA-87")
coinlattice.get_signature("SLH-DSA-SHAKE-256f")
coinlattice.get_kem("ML-KEM-1024")
list(coinlattice.KEMS), list(coinlattice.SIGNATURES)
```

| Algorithm | Seed | Meaning |
|-----------|------|---------|
| ML-KEM    | 64 bytes | `d \|\| z` of FIPS 203 (`kem.seed_bytes`) |
| ML-DSA    | 32 bytes | `xi` of FIPS 204 (`sig.seed_bytes`) |
| SLH-DSA   | 48, 72 or 96 bytes | `SK.seed \|\| SK.prf \|\| PK.seed` of FIPS 205, 3n bytes for n = 16, 24 or 32 (`sig.seed_bytes`) |

| Parameter set | Security level | Public key | Secret key | Ciphertext |
|---------------|----------------|------------|------------|------------|
| ML-KEM-512    | 1 | 800 bytes   | 1,632 bytes | 768 bytes   |
| ML-KEM-768    | 3 | 1,184 bytes | 2,400 bytes | 1,088 bytes |
| ML-KEM-1024   | 5 | 1,568 bytes | 3,168 bytes | 1,568 bytes |

The shared secret is always 32 bytes. `decaps()` never fails on a tampered
ciphertext: as FIPS 203 requires (implicit rejection), it returns a different,
unrelated secret instead.

| Parameter set | Security level | Public key | Secret key | Signature |
|---------------|----------------|------------|------------|-----------|
| ML-DSA-44     | 2 | 1,312 bytes | 2,560 bytes | 2,420 bytes |
| ML-DSA-65     | 3 | 1,952 bytes | 4,032 bytes | 3,309 bytes |
| ML-DSA-87     | 5 | 2,592 bytes | 4,896 bytes | 4,627 bytes |

| Parameter set | Security level | Public key | Secret key | Signature |
|---------------|----------------|------------|------------|-----------|
| SLH-DSA-SHA2-128s, SLH-DSA-SHAKE-128s | 1 | 32 bytes | 64 bytes  | 7,856 bytes  |
| SLH-DSA-SHA2-128f, SLH-DSA-SHAKE-128f | 1 | 32 bytes | 64 bytes  | 17,088 bytes |
| SLH-DSA-SHA2-192s, SLH-DSA-SHAKE-192s | 3 | 48 bytes | 96 bytes  | 16,224 bytes |
| SLH-DSA-SHA2-192f, SLH-DSA-SHAKE-192f | 3 | 48 bytes | 96 bytes  | 35,664 bytes |
| SLH-DSA-SHA2-256s, SLH-DSA-SHAKE-256s | 5 | 64 bytes | 128 bytes | 29,792 bytes |
| SLH-DSA-SHA2-256f, SLH-DSA-SHAKE-256f | 5 | 64 bytes | 128 bytes | 49,856 bytes |

SLH-DSA's security rests only on its hash function (SHA-2 or SHAKE). The "s"
(small) sets give shorter signatures, the "f" (fast) sets sign faster.

`sign()` uses the hedged variant by default (fresh randomness per signature).
Pass `deterministic=True` for the deterministic variant.

Explore more [Examples](https://github.com/meherett/coinlattice/tree/master/examples)

## C

```console
cmake -S . -B build
cmake --build build
ctest --test-dir build
```

This produces a static and a shared `coinlattice` library. The whole API is in
[`include/coinlattice.h`](include/coinlattice.h):

```c
#include "coinlattice.h"

uint8_t pk[COINLATTICE_SIG_MAX_PUBLIC_KEY_BYTES], sk[COINLATTICE_SIG_MAX_SECRET_KEY_BYTES];
uint8_t sig[COINLATTICE_SIG_MAX_SIGNATURE_BYTES];
uint8_t seed[32] = {0};

coinlattice_sig_keypair(COINLATTICE_ML_DSA_65, pk, sk, seed);
coinlattice_sig_sign(COINLATTICE_ML_DSA_65, sig, msg, msg_len, NULL, 0, sk, rnd);
coinlattice_sig_verify(COINLATTICE_ML_DSA_65, sig, coinlattice_sig_signature_bytes(COINLATTICE_ML_DSA_65),
               msg, msg_len, NULL, 0, pk);

uint8_t ek[COINLATTICE_KEM_MAX_PUBLIC_KEY_BYTES], dk[COINLATTICE_KEM_MAX_SECRET_KEY_BYTES];
uint8_t ct[COINLATTICE_KEM_MAX_CIPHERTEXT_BYTES], ss[COINLATTICE_KEM_SHARED_SECRET_BYTES];
uint8_t kem_seed[COINLATTICE_KEM_SEED_BYTES] = {0};

coinlattice_kem_keypair(COINLATTICE_ML_KEM_768, ek, dk, kem_seed);
coinlattice_kem_encaps(COINLATTICE_ML_KEM_768, ct, ss, ek, coins);
coinlattice_kem_decaps(COINLATTICE_ML_KEM_768, ss, ct, dk);
```

The library exports only `coinlattice_*` symbols and never calls an operating system
random source.

## Tests

```console
pip install -e .[tests]
pytest                       # bundled NIST vectors and API tests
python tests/fetch_acvp.py   # optional: download the full NIST ACVP set (~85 MB)
pytest tests/test_acvp.py    # the official ML-KEM, ML-DSA and SLH-DSA test cases
```

What is tested:

- **NIST ACVP**: every official test case that maps onto the coinlattice API: ML-KEM key generation, encapsulation,
  decapsulation and key checks; ML-DSA and SLH-DSA key generation, signing (deterministic and hedged) and
  verification.
- **Known-answer vectors** bundled in `tests/vectors/kat.json`, so the tests run offline.
- **API tests**: deterministic key pairs, round trips, implicit rejection, context strings and input checks for every
  parameter set.
- **C self-test** (`ctest`) for every parameter set.

The results were also cross-checked against [pyca/cryptography](https://cryptography.io).

## How it is built

ML-KEM comes from [mlkem-native](https://github.com/pq-code-package/mlkem-native),
ML-DSA from [mldsa-native](https://github.com/pq-code-package/mldsa-native) and
SLH-DSA from [slhdsa-c](https://github.com/pq-code-package/slhdsa-c)
(PQ Code Package, Linux Foundation), all vendored unmodified at pinned
commits (see [`vendor/VERSIONS`](vendor/VERSIONS)).

`src/` holds the build configuration and the thin API layer on top of it.
The assembly backends of mlkem-native and mldsa-native are not included, so the build is
plain C99 everywhere, at some cost in speed.

## Security

- coinlattice itself has not been independently audited.
- slhdsa-c, the SLH-DSA code, is still work in progress upstream, and its
  authors don't yet recommend it for production or for protecting sensitive
  data. ML-KEM and ML-DSA don't depend on it.
- `sign(rnd=...)` and `encaps(coins=...)` exist for test vectors. In normal
  use leave them out so fresh randomness is used.
- Secret keys are returned as Python `bytes`, which cannot be wiped from
  memory.

## License

Distributed under the [MIT](https://github.com/meherett/coinlattice/blob/master/LICENSE) license. See LICENSE for more information.
