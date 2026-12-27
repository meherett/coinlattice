=================
ML-KEM (FIPS 203)
=================

ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism, formerly Kyber) lets two parties agree on a shared secret
over an insecure channel. One side publishes a public key; the other side **encapsulates** to it and gets a ciphertext
and a 32-byte shared secret; the owner of the secret key **decapsulates** the ciphertext to recover the same secret.

.. list-table::
   :widths: 25 20 20 20 20
   :header-rows: 1

   * - Parameter set
     - Security level
     - Public key
     - Secret key
     - Ciphertext
   * - ``ML_KEM_512``
     - 1
     - 800 bytes
     - 1,632 bytes
     - 768 bytes
   * - ``ML_KEM_768``
     - 3
     - 1,184 bytes
     - 2,400 bytes
     - 1,088 bytes
   * - ``ML_KEM_1024``
     - 5
     - 1,568 bytes
     - 3,168 bytes
     - 1,568 bytes

The shared secret is always 32 bytes. ML-KEM-768 is the parameter set most protocols use.

Key pair
========

The seed is the 64-byte value ``d || z`` of FIPS 203 (``kem.seed_bytes``). The same seed always gives the same key
pair. Without a seed, one is drawn from the operating system's secure random source.

>>> import coinlattice
>>> kem = coinlattice.ML_KEM_768
>>> keys = kem.keypair(seed=bytes(64))
>>> keys.public_key[:16].hex()
'254a797885c63b1440aa389c65340ef3'
>>> len(keys.public_key), len(keys.secret_key)
(1184, 2400)

Encapsulation and decapsulation
===============================

>>> ciphertext, secret = kem.encaps(keys.public_key)
>>> len(ciphertext), len(secret)
(1088, 32)
>>> kem.decaps(keys.secret_key, ciphertext) == secret
True

``encaps(public_key, coins=...)`` takes 32 bytes that fix the encapsulation randomness. It exists for test vectors;
leave it out in normal use.

>>> ciphertext, secret = kem.encaps(keys.public_key, coins=bytes(32))
>>> secret.hex()
'b4d29cd55bab43e16554b74b9098cdfce583996c968bcd2cfd1ad9455e351fbf'

Implicit rejection
==================

``decaps()`` never fails on a tampered ciphertext. As FIPS 203 requires, it returns a different, unrelated secret
instead, so an attacker learns nothing from the result:

>>> tampered = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
>>> kem.decaps(keys.secret_key, tampered) == secret
False

A public key whose coefficients are out of range is rejected by ``encaps()``:

>>> kem.encaps(b"\xff" * kem.public_key_bytes)
Traceback (most recent call last):
  ...
coinlattice._api.CoinLatticeError: invalid key

Look up by name
===============

>>> list(coinlattice.KEMS)
['ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024']
>>> coinlattice.get_kem("ML-KEM-768")
<coinlattice.KEM ML-KEM-768>
