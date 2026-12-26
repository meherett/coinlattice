# coinlattice

[![Build Status](https://img.shields.io/github/actions/workflow/status/meherett/coinlattice/build.yml)](https://github.com/meherett/coinlattice/actions/workflows/build.yml)
[![PyPI Version](https://img.shields.io/pypi/v/coinlattice.svg?color=blue)](https://pypi.org/project/coinlattice)
[![PyPI License](https://img.shields.io/pypi/l/coinlattice?color=black)](https://pypi.org/project/coinlattice)
[![PyPI Python Version](https://img.shields.io/pypi/pyversions/coinlattice.svg)](https://pypi.org/project/coinlattice)

Post-quantum key generation and signatures on a C core, with a Python
package on top.

| Standard | Algorithm | Parameter sets |
|----------|-----------|----------------|
| FIPS 204 | ML-DSA    | ML-DSA-44, ML-DSA-65, ML-DSA-87 |

More NIST post-quantum algorithms will follow in later releases, one at a
time.

Everything is deterministic at the C level: seeds and randomness are passed
in by the caller, so the same seed gives the same key pair on every platform.

> **Status: 0.1.0a1, alpha.** Not audited. See [Security](#security) before
> using it for anything that matters.

## Python

```console
pip install --pre coinlattice
```

```python
import coinlattice

sig = coinlattice.ML_DSA_65
keys = sig.keypair(seed=bytes(32))         # same seed -> same key pair
signature = sig.sign(keys.secret_key, b"message", context=b"")
assert sig.verify(keys.public_key, b"message", signature)

# Look up by standard name
coinlattice.get_signature("ML-DSA-87")
list(coinlattice.SIGNATURES)
```

The seed is the 32-byte `xi` of FIPS 204 (`sig.seed_bytes`).

| Parameter set | Security level | Public key | Secret key | Signature |
|---------------|----------------|------------|------------|-----------|
| ML-DSA-44     | 2 | 1,312 bytes | 2,560 bytes | 2,420 bytes |
| ML-DSA-65     | 3 | 1,952 bytes | 4,032 bytes | 3,309 bytes |
| ML-DSA-87     | 5 | 2,592 bytes | 4,896 bytes | 4,627 bytes |

`sign()` uses the hedged variant by default (fresh randomness per signature).
Pass `deterministic=True` for the deterministic variant.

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
```

The library exports only `coinlattice_*` symbols and never calls an operating system
random source.

## Examples

Runnable scripts in [`examples/`](examples):

| Example | What it shows |
|---|---|
| [`ml_dsa.py`](examples/ml_dsa.py) | ML-DSA-65 key pair from a seed, hedged and deterministic signing, verifying |
| [`context.py`](examples/context.py) | context strings binding a signature to one use |
| [`algorithms.py`](examples/algorithms.py) | every parameter set with its seed, key and signature sizes |

```sh
python examples/ml_dsa.py
```

## Tests

```console
pip install ".[tests]"
pytest                       # bundled NIST vectors + API tests
python tests/fetch_acvp.py   # optional: download the full NIST ACVP set (~14 MB)
pytest tests/test_acvp.py    # the official ML-DSA test cases
```

## How it is built

ML-DSA comes from [mldsa-native](https://github.com/pq-code-package/mldsa-native)
(PQ Code Package, Linux Foundation), vendored unmodified at a pinned commit
(see [`vendor/VERSIONS`](vendor/VERSIONS)).

`src/` holds the build configuration and the thin API layer on top of it.
The assembly backends of mldsa-native are not included, so the build is
plain C99 everywhere, at some cost in speed.

## Security

- coinlattice itself has not been independently audited.
- `sign(rnd=...)` exists for test vectors. In normal
  use leave them out so fresh randomness is used.
- Secret keys are returned as Python `bytes`, which cannot be wiped from
  memory.

## Licences

coinlattice is released under the [MIT licence](LICENSE). The vendored code
keeps its own licence: see `vendor/mldsa-native/LICENSE`.
