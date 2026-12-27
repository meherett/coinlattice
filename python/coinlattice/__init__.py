"""coinlattice: post-quantum key generation, signatures and key encapsulation.

A thin Python layer over the coinlattice C library, covering

* ML-KEM (FIPS 203): ML-KEM-512, ML-KEM-768, ML-KEM-1024
* ML-DSA (FIPS 204): ML-DSA-44, ML-DSA-65, ML-DSA-87

Key generation is deterministic when a seed is given, so the same seed
always produces the same key pair::

    import coinlattice

    keys = coinlattice.ML_DSA_65.keypair(seed=bytes(32))
    signature = coinlattice.ML_DSA_65.sign(keys.secret_key, b"message")
    assert coinlattice.ML_DSA_65.verify(keys.public_key, b"message", signature)
"""

from ._api import (
    KEMS,
    ML_DSA_44,
    ML_DSA_65,
    ML_DSA_87,
    ML_KEM_512,
    ML_KEM_768,
    ML_KEM_1024,
    SIGNATURES,
    KEM,
    CoinLatticeError,
    KeyPair,
    Signature,
    get_kem,
    get_signature,
    version,
)

__version__ = "0.2.0"

__all__ = [
    "KEMS",
    "SIGNATURES",
    "KeyPair",
    "CoinLatticeError",
    "KEM",
    "Signature",
    "get_kem",
    "get_signature",
    "version",
    "ML_KEM_512",
    "ML_KEM_768",
    "ML_KEM_1024",
    "ML_DSA_44",
    "ML_DSA_65",
    "ML_DSA_87",
]
