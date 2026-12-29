# Changelog

## [v0.3.0](https://github.com/meherett/coinlattice/tree/v0.3.0) (2026-12-30)

[Full Changelog](https://github.com/meherett/coinlattice/compare/v0.2.0...v0.3.0)

Adds SLH-DSA (FIPS 205), the third NIST post-quantum standard and the first hash-based one, and Falcon (NIST round 3), the lattice signature used by Algorand and on Tron's testnet.

**New Additions:**

- Add: SLH-DSA (FIPS 205) signatures with all 12 parameter sets, `SLH-DSA-SHA2-128s` to `SLH-DSA-SHAKE-256f`, from slhdsa-c (PQ Code Package) vendored at `4d41884a`; key pairs are deterministic from a 3n-byte seed (`SK.seed || SK.prf || PK.seed`). [@meherett](https://github.com/meherett)
- Add: Falcon (NIST round 3) signatures with `Falcon-512` and `Falcon-1024`, from algorand/falcon (Thomas Pornin's reference implementation) vendored at `19f18579`, built with integer floating point emulation so key pairs from a 48-byte seed are the same on every platform. [@meherett](https://github.com/meherett)
- Add: Falcon signs in the padded format (666 or 1280 bytes) and verifies the compressed, padded and constant-time formats; it has no context string and no deterministic variant. [@meherett](https://github.com/meherett)
- Add: NIST ACVP tests for SLH-DSA key generation, signing and verification, and Falcon known-answer tests with all 200 key pairs of the official round 3 files. [@meherett](https://github.com/meherett)
- Add: SLH-DSA and Falcon documentation pages, and the `sphincs.py` and `falcon.py` examples. [@meherett](https://github.com/meherett)

**Enhancements:**

- Change: the examples are named after the algorithms' original names: `kyber.py`, `dilithium.py`, `sphincs.py` and `falcon.py` (were `ml_kem.py`, `ml_dsa.py` and `slh_dsa.py`). [@meherett](https://github.com/meherett)
- Update: `COINLATTICE_SIG_MAX_RANDOM_BYTES` from 32 into 48, the size of Falcon's signing randomness. [@meherett](https://github.com/meherett)
- Update: the algorithm and size tables list each parameter as its own tag, under a "Parameters" column. [@meherett](https://github.com/meherett)
- Update: the README and docs Quick Usage shows encapsulation and signing with all four algorithms, with the full output. [@meherett](https://github.com/meherett)
- Update: the README and docs add a Development section, and give each test and CMake command its own step. [@meherett](https://github.com/meherett)
- Update: the README gets a downloads badge, and the package description and keywords cover Falcon. [@meherett](https://github.com/meherett)
- Drop: the "How it is built" section from the README; it stays in the docs. [@meherett](https://github.com/meherett)

**Fix Bugs:**

- Fix: `COINLATTICE_VERSION_MINOR` in `coinlattice.h` now matches the version (it still said 1 in v0.2.0). [@meherett](https://github.com/meherett)
- Fix: the v0.2.0 notes said v0.1.0 was not published to PyPI; it was. [@meherett](https://github.com/meherett)

## [v0.2.0](https://github.com/meherett/coinlattice/tree/v0.2.0) (2026-12-28)

[Full Changelog](https://github.com/meherett/coinlattice/compare/v0.1.0...v0.2.0)

Adds ML-KEM (FIPS 203), the second NIST post-quantum algorithm: key encapsulation next to ML-DSA signatures.

**New Additions:**

- Add: ML-KEM (FIPS 203) key encapsulation with `ML-KEM-512`, `ML-KEM-768` and `ML-KEM-1024`, from mlkem-native (PQ Code Package) vendored at `b5367db9`. [@meherett](https://github.com/meherett)
- Add: C API `coinlattice_kem_keypair`, `coinlattice_kem_encaps` and `coinlattice_kem_decaps`; key pairs are deterministic from a 64-byte seed (`d || z`). [@meherett](https://github.com/meherett)
- Add: Python `KEM` class with `keypair()`, `encaps()` and `decaps()`, plus `KEMS` and `get_kem()`. [@meherett](https://github.com/meherett)
- Add: NIST ACVP tests for ML-KEM key generation, encapsulation, decapsulation and key checks, and the `ml_kem.py` example. [@meherett](https://github.com/meherett)
- Add: Sphinx documentation for ReadTheDocs, with the Changelog page generated from `CHANGELOG.md`; `pip install coinlattice[docs]` installs Sphinx. [@meherett](https://github.com/meherett)
- Add: `examples/README.md` with a detailed section and output for each example. [@meherett](https://github.com/meherett)

**Enhancements:**

- Update: the Build workflow runs only on pull requests and releases, no longer on every push to `master`. [@meherett](https://github.com/meherett)

## [v0.1.0](https://github.com/meherett/coinlattice/tree/v0.1.0) (2026-12-27)

[Full Changelog](https://github.com/meherett/coinlattice/compare/v0.1.0b1...v0.1.0)

First stable release of ML-DSA (FIPS 204): the same code as v0.1.0b1, marked as production/stable.

**Enhancements:**

- Change: development status from Beta into Production/Stable; the README installs with plain `pip install coinlattice` and drops the beta note. [@meherett](https://github.com/meherett)

## [v0.1.0b1](https://github.com/meherett/coinlattice/tree/v0.1.0b1) (2026-12-27)

[Full Changelog](https://github.com/meherett/coinlattice/compare/v0.1.0a1...v0.1.0b1)

First beta release: prebuilt wheels for Linux, macOS and Windows, and Python 3.10 or newer.

**Enhancements:**

- Change: minimum Python version from 3.9 into 3.10; abi3 wheels are now built for Python 3.10 and every newer version. [@meherett](https://github.com/meherett)
- Add: Tests on Linux, macOS and Windows with Python 3.10, 3.11, 3.12, 3.13 and 3.14, plus the C library self-test. [@meherett](https://github.com/meherett)
- Add: Wheels built with cibuildwheel for Linux (x86_64, aarch64; manylinux and musllinux), Windows (x64, ARM64) and macOS (x86_64, arm64), published to PyPI through Trusted Publishing on a `v*` tag. [@meherett](https://github.com/meherett)

## [v0.1.0a1](https://github.com/meherett/coinlattice/tree/v0.1.0a1) (2026-12-27)

[Full Changelog](https://github.com/meherett/coinlattice/commits/v0.1.0a1)

First alpha release: post-quantum key generation and signatures on a C core, with a Python package on top. This release covers ML-DSA; more NIST post-quantum algorithms will follow, one per release.

**New Additions:**

- Add: ML-DSA (FIPS 204) key generation, signing and verification for `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`, on [mldsa-native](https://github.com/pq-code-package/mldsa-native) (PQ Code Package). [@meherett](https://github.com/meherett)
- Add: Deterministic key pairs from a 32-byte seed (`xi`): the same seed gives the same keys on every platform. [@meherett](https://github.com/meherett)
- Add: Pure signing with an optional context string (up to 255 bytes), hedged by default or deterministic with `deterministic=True`. [@meherett](https://github.com/meherett)
- Add: C library (`include/coinlattice.h`) with a CMake build (static and shared) and a C self-test. [@meherett](https://github.com/meherett)
- Add: Python package with cffi bindings: `coinlattice.ML_DSA_65`, `get_signature()`, `keypair()`, `sign()`, `verify()`. [@meherett](https://github.com/meherett)
- Add: NIST ACVP known-answer tests (bundled subset, plus the full set via `tests/fetch_acvp.py`) and API tests. [@meherett](https://github.com/meherett)
- Add: Examples `ml_dsa.py`, `context.py` and `algorithms.py`. [@meherett](https://github.com/meherett)
- Add: abi3 wheels: one wheel per platform works on Python 3.9 and every newer version. This release ships a Windows (x64) wheel; other platforms install from the source package, which needs a C compiler. [@meherett](https://github.com/meherett)
