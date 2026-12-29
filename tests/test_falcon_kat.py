"""Known-answer tests from the Falcon round 3 submission.

tests/vectors/falcon_kat.json holds all 100 key pairs of each official KAT
file (falcon512-KAT.rsp and falcon1024-KAT.rsp, stored as SHA-256 digests)
and the first five signed messages of each, in full.

The reference key generation draws its seed from the NIST AES-256 CTR DRBG;
keygen_seed is the first 48 bytes of that DRBG. test_drbg derives it again
when the optional ``cryptography`` package is installed.
"""

import hashlib
import json
import os

import pytest

import coinlattice

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors", "falcon_kat.json")) as _handle:
    KAT = json.load(_handle)


def h(value):
    return bytes.fromhex(value)


def digest(value):
    return hashlib.sha256(value).hexdigest()


@pytest.mark.parametrize("v", KAT["keygen"], ids=lambda v: "%s-%d" % (v["alg"], v["count"]))
def test_keygen(v):
    keys = coinlattice.SIGNATURES[v["alg"]].keypair(h(v["keygen_seed"]))
    assert digest(keys.public_key) == v["pk_sha256"]
    assert digest(keys.secret_key) == v["sk_sha256"]


def compressed_signature(v):
    """Turn a NIST signed message into a signature in Falcon's compressed format.

    sm is sig_len (2 bytes) || nonce (40) || message || 0x20 + logn || s2.
    The compressed format is 0x30 + logn || nonce || s2.
    """
    sm, message = h(v["sm"]), h(v["msg"])
    sig_len = int.from_bytes(sm[:2], "big")
    nonce, body = sm[2:42], sm[42 + len(message):]
    assert sm[42:42 + len(message)] == message and len(body) == sig_len
    return bytes([body[0] + 0x10]) + nonce + body[1:]


@pytest.mark.parametrize("v", KAT["verify"], ids=lambda v: "%s-%d" % (v["alg"], v["count"]))
def test_verify(v):
    sig = coinlattice.SIGNATURES[v["alg"]]
    signature, message, public_key = compressed_signature(v), h(v["msg"]), h(v["pk"])
    assert sig.verify(public_key, message, signature)
    # Padded with zeros to the fixed length it verifies too.
    assert sig.verify(public_key, message, signature + bytes(sig.signature_bytes - len(signature)))
    assert not sig.verify(public_key, message + b"\x00", signature)


def test_drbg():
    algorithms = pytest.importorskip("cryptography.hazmat.primitives.ciphers")

    def aes(key, block):
        encryptor = algorithms.Cipher(algorithms.algorithms.AES(key), algorithms.modes.ECB()).encryptor()
        return encryptor.update(block) + encryptor.finalize()

    def increment(v):
        return ((int.from_bytes(v, "big") + 1) % (1 << 128)).to_bytes(16, "big")

    for v in KAT["keygen"][::25]:
        # randombytes_init(seed): AES256_CTR_DRBG_Update(seed, 0, 0)
        key, block, temp = bytes(32), bytes(16), b""
        for _ in range(3):
            block = increment(block)
            temp += aes(key, block)
        temp = bytes(a ^ b for a, b in zip(temp, h(v["seed"])))
        key, block = temp[:32], temp[32:]
        # randombytes(48)
        out = b""
        for _ in range(3):
            block = increment(block)
            out += aes(key, block)
        assert out == h(v["keygen_seed"])
