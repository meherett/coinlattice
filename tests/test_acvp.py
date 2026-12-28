"""Full NIST ACVP known-answer tests.

Skipped unless the vectors have been downloaded with tests/fetch_acvp.py.
Covers every ACVP case that maps onto the coinlattice API: key generation,
ML-KEM encapsulation/decapsulation and key checks, and the external "pure"
signature interface (deterministic and hedged) for ML-DSA and SLH-DSA.
Pre-hash and internal-interface cases are outside the API and are not run.
"""

import json
import os

import pytest

import coinlattice

ACVP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors", "acvp")


def load(name):
    path = os.path.join(ACVP, name + ".json")
    if not os.path.exists(path):
        pytest.skip("ACVP vectors not downloaded; run tests/fetch_acvp.py")
    with open(path) as handle:
        return json.load(handle)["testGroups"]


def h(value):
    return bytes.fromhex(value)


def pure_external(group):
    return group.get("signatureInterface") == "external" and group.get("preHash") == "pure"


def test_mlkem_keygen():
    count = 0
    for group in load("ML-KEM-keyGen-FIPS203"):
        kem = coinlattice.get_kem(group["parameterSet"])
        for t in group["tests"]:
            keys = kem.keypair(h(t["d"]) + h(t["z"]))
            assert keys.public_key == h(t["ek"]) and keys.secret_key == h(t["dk"])
            count += 1
    assert count > 0


def test_mlkem_encap_decap():
    counts = {}
    for group in load("ML-KEM-encapDecap-FIPS203"):
        kem = coinlattice.get_kem(group["parameterSet"])
        function = group["function"]
        for t in group["tests"]:
            if function == "encapsulation":
                ct, ss = kem.encaps(h(t["ek"]), h(t["m"]))
                assert ct == h(t["c"]) and ss == h(t["k"])
            elif function == "decapsulation":
                assert kem.decaps(h(t["dk"]), h(t["c"])) == h(t["k"])
            elif function == "encapsulationKeyCheck":
                try:
                    kem.encaps(h(t["ek"]), bytes(32))
                    ok = True
                except (coinlattice.CoinLatticeError, ValueError):
                    ok = False
                assert ok == t["testPassed"]
            elif function == "decapsulationKeyCheck":
                try:
                    kem.decaps(h(t["dk"]), bytes(kem.ciphertext_bytes))
                    ok = True
                except (coinlattice.CoinLatticeError, ValueError):
                    ok = False
                assert ok == t["testPassed"]
            else:
                raise AssertionError("unexpected function %r" % function)
            counts[function] = counts.get(function, 0) + 1
    assert set(counts) == {
        "encapsulation",
        "decapsulation",
        "encapsulationKeyCheck",
        "decapsulationKeyCheck",
    }


def test_mldsa_keygen():
    count = 0
    for group in load("ML-DSA-keyGen-FIPS204"):
        sig = coinlattice.get_signature(group["parameterSet"])
        for t in group["tests"]:
            keys = sig.keypair(h(t["seed"]))
            assert keys.public_key == h(t["pk"]) and keys.secret_key == h(t["sk"])
            count += 1
    assert count > 0


def test_slhdsa_keygen():
    count = 0
    for group in load("SLH-DSA-keyGen-FIPS205"):
        sig = coinlattice.get_signature(group["parameterSet"])
        for t in group["tests"]:
            keys = sig.keypair(h(t["skSeed"]) + h(t["skPrf"]) + h(t["pkSeed"]))
            assert keys.public_key == h(t["pk"]) and keys.secret_key == h(t["sk"])
            count += 1
    assert count > 0


@pytest.mark.parametrize(
    "name,rnd_field",
    [("ML-DSA-sigGen-FIPS204", "rnd"), ("SLH-DSA-sigGen-FIPS205", "additionalRandomness")],
)
def test_siggen(name, rnd_field):
    count = 0
    for group in load(name):
        if not pure_external(group):
            continue
        sig = coinlattice.get_signature(group["parameterSet"])
        for t in group["tests"]:
            if group["deterministic"]:
                got = sig.sign(h(t["sk"]), h(t["message"]), h(t["context"]), deterministic=True)
            else:
                got = sig.sign(h(t["sk"]), h(t["message"]), h(t["context"]), rnd=h(t[rnd_field]))
            assert got == h(t["signature"]), (group["parameterSet"], t["tcId"])
            count += 1
    assert count > 0


@pytest.mark.parametrize("name", ["ML-DSA-sigVer-FIPS204", "SLH-DSA-sigVer-FIPS205"])
def test_sigver(name):
    passed = failed = 0
    for group in load(name):
        if not pure_external(group):
            continue
        sig = coinlattice.get_signature(group["parameterSet"])
        for t in group["tests"]:
            context = h(t["context"])
            if len(context) > 255:
                ok = False
            else:
                ok = sig.verify(h(t["pk"]), h(t["message"]), h(t["signature"]), context)
            assert ok == t["testPassed"], (group["parameterSet"], t["tcId"], t.get("reason"))
            passed += t["testPassed"]
            failed += not t["testPassed"]
    assert passed > 0 and failed > 0
