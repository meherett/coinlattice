#!/usr/bin/env python3

import coinlattice

print("coinlattice", coinlattice.version())
print()
print(f"{'Signature':<22}{'Seed':>6}{'Public Key':>12}{'Secret Key':>12}{'Signature':>11}")
for name in coinlattice.SIGNATURES:
    sig = coinlattice.get_signature(name)
    print(f"{sig.name:<22}{sig.seed_bytes:>6}{sig.public_key_bytes:>12}{sig.secret_key_bytes:>12}{sig.signature_bytes:>11}")
print()
print(f"{'KEM':<22}{'Seed':>6}{'Public Key':>12}{'Secret Key':>12}{'Ciphertext':>11}")
for name in coinlattice.KEMS:
    kem = coinlattice.get_kem(name)
    print(f"{kem.name:<22}{kem.seed_bytes:>6}{kem.public_key_bytes:>12}{kem.secret_key_bytes:>12}{kem.ciphertext_bytes:>11}")
