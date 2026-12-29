"""coinlattice: post-quantum key generation, signatures and key encapsulation.

A thin Python layer over the coinlattice C library, covering

* ML-KEM  (FIPS 203): ML-KEM-512, ML-KEM-768, ML-KEM-1024
* ML-DSA  (FIPS 204): ML-DSA-44, ML-DSA-65, ML-DSA-87
* SLH-DSA (FIPS 205): all 12 parameter sets
* Falcon  (round 3):  Falcon-512, Falcon-1024

Key generation is deterministic when a seed is given, so the same seed
always produces the same key pair::

    import coinlattice

    keys = coinlattice.ML_DSA_65.keypair(seed=bytes(32))
    signature = coinlattice.ML_DSA_65.sign(keys.secret_key, b"message")
    assert coinlattice.ML_DSA_65.verify(keys.public_key, b"message", signature)
"""

from ._api import (
    FALCON_512,
    FALCON_1024,
    KEMS,
    ML_DSA_44,
    ML_DSA_65,
    ML_DSA_87,
    ML_KEM_512,
    ML_KEM_768,
    ML_KEM_1024,
    SLH_DSA_SHA2_128F,
    SLH_DSA_SHA2_128S,
    SLH_DSA_SHA2_192F,
    SLH_DSA_SHA2_192S,
    SLH_DSA_SHA2_256F,
    SLH_DSA_SHA2_256S,
    SLH_DSA_SHAKE_128F,
    SLH_DSA_SHAKE_128S,
    SLH_DSA_SHAKE_192F,
    SLH_DSA_SHAKE_192S,
    SLH_DSA_SHAKE_256F,
    SLH_DSA_SHAKE_256S,
    SIGNATURES,
    KEM,
    CoinLatticeError,
    KeyPair,
    Signature,
    get_kem,
    get_signature,
    version,
)

__version__ = "0.3.0"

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
    "SLH_DSA_SHA2_128S",
    "SLH_DSA_SHA2_128F",
    "SLH_DSA_SHA2_192S",
    "SLH_DSA_SHA2_192F",
    "SLH_DSA_SHA2_256S",
    "SLH_DSA_SHA2_256F",
    "SLH_DSA_SHAKE_128S",
    "SLH_DSA_SHAKE_128F",
    "SLH_DSA_SHAKE_192S",
    "SLH_DSA_SHAKE_192F",
    "SLH_DSA_SHAKE_256S",
    "SLH_DSA_SHAKE_256F",
    "FALCON_512",
    "FALCON_1024",
]
