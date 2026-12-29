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
        "Falcon-512", "Falcon-1024",
    ]
    assert coinlattice.get_kem("ML-KEM-768") is coinlattice.ML_KEM_768
    assert coinlattice.get_signature("ML-DSA-65") is coinlattice.ML_DSA_65
    assert coinlattice.get_signature("SLH-DSA-SHAKE-256f") is coinlattice.SLH_DSA_SHAKE_256F
    assert coinlattice.get_signature("Falcon-512") is coinlattice.FALCON_512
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


FALCONS = [coinlattice.FALCON_512, coinlattice.FALCON_1024]


@pytest.mark.parametrize("sig", FALCONS, ids=lambda s: s.name)
def test_falcon_round_trip(sig):
    n = 512 if sig is coinlattice.FALCON_512 else 1024
    assert (sig.seed_bytes, sig.random_bytes) == (48, 48)
    assert sig.public_key_bytes == {512: 897, 1024: 1793}[n]
    assert sig.secret_key_bytes == {512: 1281, 1024: 2305}[n]
    assert sig.signature_bytes == {512: 666, 1024: 1280}[n]

    seed = bytes(range(48))
    keys = sig.keypair(seed)
    assert keys == sig.keypair(seed)
    assert keys.public_key[0] == {512: 0x09, 1024: 0x0A}[n]
    assert keys.secret_key[0] == {512: 0x59, 1024: 0x5A}[n]

    message, rnd = b"message", bytes(48)
    padded = sig.sign(keys.secret_key, message, rnd=rnd)
    assert padded == sig.sign(keys.secret_key, message, rnd=rnd)
    assert len(padded) == sig.signature_bytes and padded[0] == {512: 0x39, 1024: 0x3A}[n]
    assert sig.verify(keys.public_key, message, padded)

    # Without the trailing zeros it is the compressed format, which also verifies.
    compressed = padded.rstrip(b"\x00")
    assert len(compressed) < len(padded)
    assert sig.verify(keys.public_key, message, compressed)

    hedged = sig.sign(keys.secret_key, message)
    assert hedged != padded and sig.verify(keys.public_key, message, hedged)

    assert not sig.verify(keys.public_key, b"other", hedged)
    assert not sig.verify(keys.public_key, message, compressed[:-1])
    flipped = hedged[:100] + bytes([hedged[100] ^ 1]) + hedged[101:]
    assert not sig.verify(keys.public_key, message, flipped)
    assert not sig.verify(sig.keypair().public_key, message, hedged)
    assert sig.verify(keys.public_key, b"", sig.sign(keys.secret_key, b""))


def test_falcon_input_checks():
    sig = coinlattice.FALCON_512
    keys = sig.keypair()
    with pytest.raises(ValueError):
        sig.keypair(bytes(32))
    with pytest.raises(ValueError):
        sig.sign(keys.secret_key, b"m", b"context")
    with pytest.raises(ValueError):
        sig.sign(keys.secret_key, b"m", deterministic=True)
    with pytest.raises(ValueError):
        sig.verify(keys.public_key, b"m", sig.sign(keys.secret_key, b"m"), b"context")
    # A Falcon-512 signature is not a Falcon-1024 one, and the keys don't mix.
    other = coinlattice.FALCON_1024.keypair(bytes(48))
    with pytest.raises(ValueError):
        coinlattice.FALCON_1024.sign(keys.secret_key, b"m")
    assert not coinlattice.FALCON_1024.verify(other.public_key, b"m", sig.sign(keys.secret_key, b"m"))
    with pytest.raises(coinlattice.CoinLatticeError):
        sig.sign(bytes(sig.secret_key_bytes), b"m")
    assert not sig.verify(keys.public_key, b"m", b"")

