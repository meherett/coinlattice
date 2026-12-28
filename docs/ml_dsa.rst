=================
ML-DSA (FIPS 204)
=================

ML-DSA (Module-Lattice-Based Digital Signature Algorithm, formerly Dilithium) signs messages. A signature made with the
secret key can be verified by anyone with the public key.

.. list-table::
   :widths: 25 20 20 20 20
   :header-rows: 1

   * - Parameter set
     - Security level
     - Public key
     - Secret key
     - Signature
   * - ``ML_DSA_44``
     - 2
     - 1,312 bytes
     - 2,560 bytes
     - 2,420 bytes
   * - ``ML_DSA_65``
     - 3
     - 1,952 bytes
     - 4,032 bytes
     - 3,309 bytes
   * - ``ML_DSA_87``
     - 5
     - 2,592 bytes
     - 4,896 bytes
     - 4,627 bytes

Key pair
========

The seed is the 32-byte ``xi`` of FIPS 204 (``sig.seed_bytes``). The same seed always gives the same key pair. Without
a seed, one is drawn from the operating system's secure random source.

>>> import coinlattice
>>> sig = coinlattice.ML_DSA_65
>>> keys = sig.keypair(seed=bytes(32))
>>> keys.public_key[:16].hex()
'424b2f267e58d5b3b44d71acfc6a656b'

Signing and verifying
=====================

``sign()`` uses the hedged variant by default, with fresh randomness for every signature, so two signatures of the
same message differ. Both verify.

>>> signature = sig.sign(keys.secret_key, b"hello")
>>> sig.verify(keys.public_key, b"hello", signature)
True
>>> sig.verify(keys.public_key, b"hello!", signature)
False

Pass ``deterministic=True`` for the deterministic variant: the same key and message always give the same signature.

>>> signature = sig.sign(keys.secret_key, b"hello", deterministic=True)
>>> signature[:16].hex(), len(signature)
('e46379c1e2139406eaeb037904116d5a', 3309)

Context strings
===============

A context string (up to 255 bytes) binds a signature to one use. A signature only verifies with the same context:

>>> signature = sig.sign(keys.secret_key, b"hello", context=b"login")
>>> sig.verify(keys.public_key, b"hello", signature, context=b"login")
True
>>> sig.verify(keys.public_key, b"hello", signature, context=b"payment")
False

Look up by name
===============

>>> [name for name in coinlattice.SIGNATURES if name.startswith("ML-DSA")]
['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']
>>> coinlattice.get_signature("ML-DSA-87")
<coinlattice.Signature ML-DSA-87>
