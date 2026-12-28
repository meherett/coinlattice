===========
coinlattice
===========

|Build Status| |PyPI Version| |Documentation Status| |PyPI License| |PyPI Python Version|

.. |Build Status| image:: https://img.shields.io/github/actions/workflow/status/meherett/coinlattice/build.yml
   :target: https://github.com/meherett/coinlattice/actions/workflows/build.yml

.. |PyPI Version| image:: https://img.shields.io/pypi/v/coinlattice.svg?color=blue
   :target: https://pypi.org/project/coinlattice

.. |Documentation Status| image:: https://readthedocs.org/projects/coinlattice/badge/?version=latest
   :target: https://coinlattice.readthedocs.io

.. |PyPI License| image:: https://img.shields.io/pypi/l/coinlattice?color=black
   :target: https://pypi.org/project/coinlattice

.. |PyPI Python Version| image:: https://img.shields.io/pypi/pyversions/coinlattice.svg
   :target: https://pypi.org/project/coinlattice

Post-quantum key generation, signatures and key encapsulation on a C core, with a Python package on top.

.. epigraph::

    coinlattice is inspired by `coincurve <https://github.com/ofek/coincurve>`_, the fast Python library for secp256k1:
    coincurve covers elliptic curves, coinlattice covers the NIST post-quantum standards: lattice-based ML-KEM and
    ML-DSA, and hash-based SLH-DSA.

.. list-table::
   :widths: 20 20 60
   :header-rows: 1

   * - Standard
     - Algorithm
     - Parameter sets
   * - FIPS 203
     - :doc:`ML-KEM <ml_kem>`
     - ML-KEM-512, ML-KEM-768, ML-KEM-1024
   * - FIPS 204
     - :doc:`ML-DSA <ml_dsa>`
     - ML-DSA-44, ML-DSA-65, ML-DSA-87
   * - FIPS 205
     - :doc:`SLH-DSA <slh_dsa>`
     - SLH-DSA-SHA2-128s/f, -192s/f, -256s/f and SLH-DSA-SHAKE-128s/f, -192s/f, -256s/f

Everything is deterministic at the C level: seeds and randomness are passed in by the caller, so the same seed gives
the same key pair on every platform.

Quick start
===========

::

    pip install coinlattice

>>> import coinlattice
>>> sig = coinlattice.ML_DSA_65
>>> keys = sig.keypair(seed=bytes(32))
>>> signature = sig.sign(keys.secret_key, b"message")
>>> sig.verify(keys.public_key, b"message", signature)
True
>>> kem = coinlattice.ML_KEM_768
>>> keys = kem.keypair(seed=bytes(64))
>>> ciphertext, secret = kem.encaps(keys.public_key)
>>> kem.decaps(keys.secret_key, ciphertext) == secret
True

Explore more `Examples <https://github.com/meherett/coinlattice/tree/master/examples>`_

How it is built
===============

ML-KEM comes from `mlkem-native <https://github.com/pq-code-package/mlkem-native>`_, ML-DSA from
`mldsa-native <https://github.com/pq-code-package/mldsa-native>`_ and SLH-DSA from
`slhdsa-c <https://github.com/pq-code-package/slhdsa-c>`_ (PQ Code Package, Linux Foundation), all vendored
unmodified at pinned commits. coinlattice adds a small C API on top of them and Python bindings with
`cffi <https://cffi.readthedocs.io>`_.

The assembly backends are not included, so the build is plain C99 everywhere. Wheels are built for Linux, macOS and
Windows, and one wheel (abi3) works on Python 3.10 and every newer version.

Testing
=======

::

    pip install -e .[tests]
    pytest                       # bundled NIST vectors and API tests
    python tests/fetch_acvp.py   # optional: download the full NIST ACVP set (~85 MB)
    pytest tests/test_acvp.py    # the official ML-KEM, ML-DSA and SLH-DSA test cases

What is tested:

- **NIST ACVP**: every official test case that maps onto the coinlattice API: ML-KEM key generation, encapsulation,
  decapsulation and key checks; ML-DSA and SLH-DSA key generation, signing (deterministic and hedged) and
  verification.
- **Known-answer vectors** bundled in ``tests/vectors/kat.json``, so the tests run offline.
- **API tests**: deterministic key pairs, round trips, implicit rejection, context strings and input checks for every
  parameter set.
- **C self-test** (``ctest``) for every parameter set.

The results were also cross-checked against `pyca/cryptography <https://cryptography.io>`_.

Security
========

- coinlattice itself has not been independently audited. The algorithms come from mlkem-native, mldsa-native and
  slhdsa-c of the PQ Code Package, vendored unmodified.
- slhdsa-c, the SLH-DSA code, is still work in progress upstream, and its authors don't yet recommend it for
  production or for protecting sensitive data. ML-KEM and ML-DSA don't depend on it.
- ``sign(rnd=...)`` and ``encaps(coins=...)`` exist for test vectors. In normal use leave them out, so fresh
  randomness from the operating system is used.
- Secret keys are returned as Python ``bytes``, which cannot be wiped from memory.
- The C library never calls an operating system random source. Callers of the C API must pass seeds and randomness
  from a cryptographically secure source.

To report a security issue, please open an issue on `GitHub <https://github.com/meherett/coinlattice/issues>`_
without exploit details, or contact the maintainer privately.

License
=======

Distributed under the `MIT <https://github.com/meherett/coinlattice/blob/master/LICENSE>`_ license. See LICENSE for more information.
