#!/usr/bin/env python3

import coinlattice

# SLH-DSA-SHA2-128s (FIPS 205), hash-based signatures at NIST security level 1.
# Note: the upstream slhdsa-c is still work in progress; see the README's Security section.
slh_dsa = coinlattice.SLH_DSA_SHA2_128S

# The seed is SK.seed || SK.prf || PK.seed: 3 x 16 = 48 bytes for the 128-bit sets
seed: bytes = bytes(range(slh_dsa.seed_bytes))
keys = slh_dsa.keypair(seed=seed)
print("Algorithm:", slh_dsa.name)
print("Same seed, same key:", keys == slh_dsa.keypair(seed=seed))
print("Public Key:", keys.public_key.hex(), f"({len(keys.public_key)} bytes)")
print("Secret Key:", f"({len(keys.secret_key)} bytes)")

message: bytes = b"Hello, post-quantum world!"

# Hedged signing (default): fresh randomness each time, both signatures valid
signature_1 = slh_dsa.sign(keys.secret_key, message)
signature_2 = slh_dsa.sign(keys.secret_key, message)
print("Signature:", signature_1[:32].hex() + "...", f"({len(signature_1)} bytes)")
print("Hedged signatures differ:", signature_1 != signature_2)
print("Verify:", slh_dsa.verify(keys.public_key, message, signature_1))
print("Verify tampered message:", slh_dsa.verify(keys.public_key, b"Hello, quantum world!", signature_1))

# Deterministic signing: same key + message -> same signature
print("Deterministic is repeatable:",
      slh_dsa.sign(keys.secret_key, message, deterministic=True) ==
      slh_dsa.sign(keys.secret_key, message, deterministic=True))
