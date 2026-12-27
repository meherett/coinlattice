"""Known-answer tests from the bundled subset of the NIST ACVP vectors.

tests/vectors/kat.json holds a small selection of official vectors, with
long expected outputs stored as SHA-256 digests to keep the file small. The
complete set is exercised by tests/test_acvp.py.
"""

import hashlib
import json
import os

import pytest

import coinlattice

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors", "kat.json")) as _handle:
    KAT = json.load(_handle)


def h(value):
    return bytes.fromhex(value)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def algorithm(name):
    return coinlattice.KEMS[name] if name in coinlattice.KEMS else coinlattice.SIGNATURES[name]


@pytest.mark.parametrize("v", KAT["keygen"], ids=lambda v: v["alg"])
def test_keygen(v):
    keys = algorithm(v["alg"]).keypair(h(v["seed"]))
    assert digest(keys.public_key) == v["pk_sha256"]
    assert digest(keys.secret_key) == v["sk_sha256"]


@pytest.mark.parametrize("v", KAT["sign"], ids=lambda v: v["alg"] + ("-hedged" if "rnd" in v else "-det"))
def test_sign(v):
    sig = coinlattice.SIGNATURES[v["alg"]]
    if "rnd" in v:
        got = sig.sign(h(v["sk"]), h(v["message"]), h(v["context"]), rnd=h(v["rnd"]))
    else:
        got = sig.sign(h(v["sk"]), h(v["message"]), h(v["context"]), deterministic=True)
    assert digest(got) == v["sig_sha256"]


@pytest.mark.parametrize("v", KAT["verify"], ids=lambda v: v["alg"])
def test_verify(v):
    sig = coinlattice.SIGNATURES[v["alg"]]
    assert sig.verify(h(v["pk"]), h(v["message"]), h(v["signature"]), h(v["context"])) == v["valid"]


@pytest.mark.parametrize("v", KAT["encaps"], ids=lambda v: v["alg"])
def test_encaps(v):
    ct, ss = coinlattice.KEMS[v["alg"]].encaps(h(v["pk"]), h(v["coins"]))
    assert digest(ct) == v["ct_sha256"]
    assert ss == h(v["ss"])


@pytest.mark.parametrize("v", KAT["decaps"], ids=lambda v: v["alg"])
def test_decaps(v):
    assert coinlattice.KEMS[v["alg"]].decaps(h(v["sk"]), h(v["ct"])) == h(v["ss"])


@pytest.mark.parametrize("v", KAT["sign"], ids=lambda v: v["alg"] + ("-hedged" if "rnd" in v else "-det"))
def test_sign(v):
    sig = coinlattice.SIGNATURES[v["alg"]]
    if "rnd" in v:
        got = sig.sign(h(v["sk"]), h(v["message"]), h(v["context"]), rnd=h(v["rnd"]))
    else:
        got = sig.sign(h(v["sk"]), h(v["message"]), h(v["context"]), deterministic=True)
    assert digest(got) == v["sig_sha256"]


@pytest.mark.parametrize("v", KAT["verify"], ids=lambda v: v["alg"])
def test_verify(v):
    sig = coinlattice.SIGNATURES[v["alg"]]
    assert sig.verify(h(v["pk"]), h(v["message"]), h(v["signature"]), h(v["context"])) == v["valid"]
