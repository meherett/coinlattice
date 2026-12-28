"""Behaviour of the Python API: round trips, determinism and input checks."""

import pytest

import coinlattice

# The SLH-DSA "s" (small) sets sign slowly; the round trips use the fast ones.
FAST_SIGNATURES = [
    s for s in coinlattice.SIGNATURES.values() if s.name.startswith("ML-DSA") or s.name.endswith("f")
]


def test_version():
    assert coinlattice.version() == coinlattice.__version__


def test_registry():
    assert list(coinlattice.KEMS) == ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
    assert list(coinlattice.SIGNATURES) == [
        "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
        "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f", "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f",
        "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f",
    ]
    assert coinlattice.get_kem("ML-KEM-768") is coinlattice.ML_KEM_768
    assert coinlattice.get_signature("ML-DSA-65") is coinlattice.ML_DSA_65
    assert coinlattice.get_signature("SLH-DSA-SHAKE-256f") is coinlattice.SLH_DSA_SHAKE_256F
    with pytest.raises(ValueError):
        coinlattice.get_kem("ML-KEM-42")
    with pytest.raises(ValueError):
        coinlattice.get_signature("nope")


@pytest.mark.parametrize("kem", coinlattice.KEMS.values(), ids=lambda k: k.name)
def test_kem_round_trip(kem):
    seed = bytes(range(64))
    keys = kem.keypair(seed)
    assert keys == kem.keypair(seed)
    assert len(keys.public_key) == kem.public_key_bytes
    assert len(keys.secret_key) == kem.secret_key_bytes
    assert kem.keypair() != kem.keypair()

    ciphertext, secret = kem.encaps(keys.public_key)
    assert len(ciphertext) == kem.ciphertext_bytes and len(secret) == 32
    assert kem.decaps(keys.secret_key, ciphertext) == secret
    assert kem.encaps(keys.public_key)[0] != ciphertext

    tampered = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
    assert kem.decaps(keys.secret_key, tampered) != secret


@pytest.mark.parametrize("kem", coinlattice.KEMS.values(), ids=lambda k: k.name)
def test_kem_input_checks(kem):
    keys = kem.keypair()
    with pytest.raises(ValueError):
        kem.keypair(bytes(63))
    with pytest.raises(TypeError):
        kem.keypair("not bytes")
    with pytest.raises(ValueError):
        kem.encaps(keys.public_key[:-1])
    with pytest.raises(ValueError):
        kem.decaps(keys.secret_key, bytes(3))
    with pytest.raises(coinlattice.CoinLatticeError):
        kem.encaps(b"\xff" * kem.public_key_bytes)


@pytest.mark.parametrize("sig", FAST_SIGNATURES, ids=lambda s: s.name)
def test_signature_round_trip(sig):
    seed = bytes(range(sig.seed_bytes))
    keys = sig.keypair(seed)
    assert keys == sig.keypair(seed)
    assert len(keys.public_key) == sig.public_key_bytes
    assert len(keys.secret_key) == sig.secret_key_bytes

    message, context = b"message", b"context"
    deterministic = sig.sign(keys.secret_key, message, context, deterministic=True)
    assert deterministic == sig.sign(keys.secret_key, message, context, deterministic=True)
    assert len(deterministic) == sig.signature_bytes
    assert sig.verify(keys.public_key, message, deterministic, context)

    hedged = sig.sign(keys.secret_key, message, context)
    assert hedged != deterministic
    assert sig.verify(keys.public_key, message, hedged, context)

    assert not sig.verify(keys.public_key, b"other", hedged, context)
    assert not sig.verify(keys.public_key, message, hedged, b"")
    assert not sig.verify(keys.public_key, message, hedged[:-1], context)
    flipped = hedged[:10] + bytes([hedged[10] ^ 1]) + hedged[11:]
    assert not sig.verify(keys.public_key, message, flipped, context)
    other = sig.keypair()
    assert not sig.verify(other.public_key, message, hedged, context)

    empty = sig.sign(keys.secret_key, b"", deterministic=True)
    assert sig.verify(keys.public_key, b"", empty)


@pytest.mark.parametrize("sig", [coinlattice.ML_DSA_44, coinlattice.SLH_DSA_SHA2_128F], ids=lambda s: s.name)
def test_signature_input_checks(sig):
    keys = sig.keypair()
    with pytest.raises(ValueError):
        sig.keypair(bytes(sig.seed_bytes + 1))
    with pytest.raises(ValueError):
        sig.sign(keys.secret_key, b"m", bytes(256))
    with pytest.raises(ValueError):
        sig.sign(keys.secret_key, b"m", rnd=bytes(sig.random_bytes), deterministic=True)
    with pytest.raises(ValueError):
        sig.sign(keys.secret_key, b"m", rnd=bytes(sig.random_bytes + 1))
    with pytest.raises(ValueError):
        sig.sign(keys.secret_key[:-1], b"m")
    with pytest.raises(TypeError):
        sig.sign(keys.secret_key, "text")
    assert not sig.verify(keys.public_key, b"m", b"", b"")
    assert sig.verify(keys.public_key, bytearray(b"m"), sig.sign(keys.secret_key, memoryview(b"m")))
