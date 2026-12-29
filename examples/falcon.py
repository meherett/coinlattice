#!/usr/bin/env python3

import coinlattice

# Falcon-512 (NIST round 3), lattice-based signatures at NIST security level 1.
# Note: this is Falcon as used by chains today, not yet FN-DSA (FIPS 206).
falcon = coinlattice.FALCON_512

# The seed is 48 bytes, fed to SHAKE256 as in the reference key generation
seed: bytes = bytes(range(falcon.seed_bytes))
keys = falcon.keypair(seed=seed)
print("Algorithm:", falcon.name)
print("Same seed, same key:", keys == falcon.keypair(seed=seed))
print("Public Key:", keys.public_key[:32].hex() + "...", f"({len(keys.public_key)} bytes)")
print("Secret Key:", f"({len(keys.secret_key)} bytes)")

message: bytes = b"Hello, post-quantum world!"

# Signing always uses fresh randomness; Falcon has no deterministic variant
signature = falcon.sign(keys.secret_key, message)
print("Signature:", signature[:32].hex() + "...", f"({len(signature)} bytes, padded)")
print("Verify:", falcon.verify(keys.public_key, message, signature))
print("Verify tampered message:", falcon.verify(keys.public_key, b"Hello, quantum world!", signature))

# Without the trailing zero bytes it is the compressed format, which also verifies
compressed: bytes = signature.rstrip(b"\x00")
print("Compressed:", f"({len(compressed)} bytes)")
print("Verify compressed:", falcon.verify(keys.public_key, message, compressed))
