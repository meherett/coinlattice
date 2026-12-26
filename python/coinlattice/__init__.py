"""coinlattice: post-quantum key generation and signatures.

A thin Python layer over the coinlattice C library, covering

* ML-DSA (FIPS 204): ML-DSA-44, ML-DSA-65, ML-DSA-87

Key generation is deterministic when a seed is given, so the same seed
always produces the same key pair::

    import coinlattice

    keys = coinlattice.ML_DSA_65.keypair(seed=bytes(32))
    signature = coinlattice.ML_DSA_65.sign(keys.secret_key, b"message")
    assert coinlattice.ML_DSA_65.verify(keys.public_key, b"message", signature)
"""

from ._api import (
    ML_DSA_44,
    ML_DSA_65,
    ML_DSA_87,
    SIGNATURES,
    CoinLatticeError,
    KeyPair,
    Signature,
    get_signature,
    version,
)

__version__ = "0.1.0a1"

__all__ = [
    "SIGNATURES",
    "KeyPair",
    "CoinLatticeError",
    "Signature",
    "get_signature",
    "version",
    "ML_DSA_44",
    "ML_DSA_65",
    "ML_DSA_87",
]
