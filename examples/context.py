#!/usr/bin/env python3

import coinlattice

# A context string (0-255 bytes) binds a signature to one use, so a
# signature made for one purpose can't be replayed for another.
ml_dsa = coinlattice.ML_DSA_65
keys = ml_dsa.keypair(seed=bytes(32))
message: bytes = b"send 1 BTC"

signature = ml_dsa.sign(keys.secret_key, message, context=b"wallet/transaction")
print("Same context:", ml_dsa.verify(keys.public_key, message, signature, context=b"wallet/transaction"))
print("Other context:", ml_dsa.verify(keys.public_key, message, signature, context=b"wallet/login"))
print("No context:", ml_dsa.verify(keys.public_key, message, signature))

try:
    ml_dsa.sign(keys.secret_key, message, context=bytes(256))
except (coinlattice.CoinLatticeError, ValueError) as error:
    print("256-byte context rejected:", type(error).__name__)
