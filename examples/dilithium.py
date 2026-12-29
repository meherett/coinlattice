#!/usr/bin/env python3

import coinlattice

# ML-DSA-65 (FIPS 204), NIST security level 3
ml_dsa = coinlattice.ML_DSA_65

# Same 32-byte seed -> same key pair, on every platform
seed: bytes = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
keys = ml_dsa.keypair(seed=seed)
print("Algorithm:", ml_dsa.name)
print("Same seed, same key:", keys == ml_dsa.keypair(seed=seed))
print("Public Key:", keys.public_key[:32].hex() + "...", f"({len(keys.public_key)} bytes)")
print("Secret Key:", f"({len(keys.secret_key)} bytes)")

message: bytes = b"Hello, post-quantum world!"

# Hedged signing (default): fresh randomness each time, both signatures valid
signature_1 = ml_dsa.sign(keys.secret_key, message)
signature_2 = ml_dsa.sign(keys.secret_key, message)
print("Signature:", signature_1[:32].hex() + "...", f"({len(signature_1)} bytes)")
print("Hedged signatures differ:", signature_1 != signature_2)
print("Verify:", ml_dsa.verify(keys.public_key, message, signature_1))
print("Verify tampered message:", ml_dsa.verify(keys.public_key, b"Hello, quantum world!", signature_1))

# Deterministic signing: same key + message -> same signature
print("Deterministic is repeatable:",
      ml_dsa.sign(keys.secret_key, message, deterministic=True) ==
      ml_dsa.sign(keys.secret_key, message, deterministic=True))
