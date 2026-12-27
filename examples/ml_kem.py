#!/usr/bin/env python3

import coinlattice

# ML-KEM-768 (FIPS 203): agree on a shared secret over an insecure channel
ml_kem = coinlattice.ML_KEM_768

# Receiver: key pair from a 64-byte seed (d || z)
seed: bytes = bytes(range(64))
receiver = ml_kem.keypair(seed=seed)
print("Algorithm:", ml_kem.name)
print("Public Key:", f"({len(receiver.public_key)} bytes)")

# Sender: encapsulate to the receiver's public key
ciphertext, sender_secret = ml_kem.encaps(receiver.public_key)
print("Ciphertext:", f"({len(ciphertext)} bytes)")

# Receiver: decapsulate with the secret key
receiver_secret = ml_kem.decaps(receiver.secret_key, ciphertext)
print("Shared Secret:", sender_secret.hex())
print("Both sides agree:", sender_secret == receiver_secret)
