==================
SLH-DSA (FIPS 205)
==================

SLH-DSA (Stateless Hash-Based Digital Signature Algorithm, formerly SPHINCS+) signs messages. Its security rests only
on the hash function, SHA-2 or SHAKE, not on lattices. Keys are small and signatures are large. The "s" (small) sets
give shorter signatures, and the "f" (fast) sets sign faster.

.. warning::

    The SLH-DSA code comes from `slhdsa-c <https://github.com/pq-code-package/slhdsa-c>`_, which is still work in
    progress upstream: its authors don't yet recommend it for production or for protecting sensitive data. ML-KEM and
    ML-DSA don't depend on it.

.. list-table::
   :widths: 30 15 15 15 20
   :header-rows: 1

   * - Parameter set
     - Security level
     - Public key
     - Secret key
     - Signature
   * - ``SLH_DSA_SHA2_128S``
     - 1
     - 32 bytes
     - 64 bytes
     - 7,856 bytes
   * - ``SLH_DSA_SHA2_128F``
     - 1
     - 32 bytes
     - 64 bytes
     - 17,088 bytes
   * - ``SLH_DSA_SHA2_192S``
     - 3
     - 48 bytes
     - 96 bytes
     - 16,224 bytes
   * - ``SLH_DSA_SHA2_192F``
     - 3
     - 48 bytes
     - 96 bytes
     - 35,664 bytes
   * - ``SLH_DSA_SHA2_256S``
     - 5
     - 64 bytes
     - 128 bytes
     - 29,792 bytes
   * - ``SLH_DSA_SHA2_256F``
     - 5
     - 64 bytes
     - 128 bytes
     - 49,856 bytes
   * - ``SLH_DSA_SHAKE_128S``
     - 1
     - 32 bytes
     - 64 bytes
     - 7,856 bytes
   * - ``SLH_DSA_SHAKE_128F``
     - 1
     - 32 bytes
     - 64 bytes
     - 17,088 bytes
   * - ``SLH_DSA_SHAKE_192S``
     - 3
     - 48 bytes
     - 96 bytes
     - 16,224 bytes
   * - ``SLH_DSA_SHAKE_192F``
     - 3
     - 48 bytes
     - 96 bytes
     - 35,664 bytes
   * - ``SLH_DSA_SHAKE_256S``
     - 5
     - 64 bytes
     - 128 bytes
     - 29,792 bytes
   * - ``SLH_DSA_SHAKE_256F``
     - 5
     - 64 bytes
     - 128 bytes
     - 49,856 bytes

Key pair
========

The seed is ``SK.seed || SK.prf || PK.seed`` of FIPS 205: 3n bytes, where n is 16, 24 or 32 (``sig.seed_bytes`` is 48,
72 or 96). The same seed always gives the same key pair. Without a seed, one is drawn from the operating system's
secure random source.

>>> import coinlattice
>>> sig = coinlattice.SLH_DSA_SHA2_128S
>>> sig.seed_bytes
48
>>> keys = sig.keypair(seed=bytes(48))
>>> keys.public_key.hex()
'00000000000000000000000000000000be6bd7e8e198eaf62d572f13fc79f26f'

The public key is ``PK.seed || PK.root``, so its first n bytes are the last part of the seed.

Signing and verifying
=====================

``sign()`` uses the hedged variant by default, with fresh randomness (``addrnd``, n bytes) for every signature, so two
signatures of the same message differ. Both verify.

>>> signature = sig.sign(keys.secret_key, b"hello")
>>> sig.verify(keys.public_key, b"hello", signature)
True
>>> sig.verify(keys.public_key, b"hello!", signature)
False

Pass ``deterministic=True`` for the deterministic variant: the same key and message always give the same signature.

>>> signature = sig.sign(keys.secret_key, b"hello", deterministic=True)
>>> signature[:16].hex(), len(signature)
('c6b8f21bd9e3d10016c76e956c406156', 7856)

Context strings
===============

A context string (up to 255 bytes) binds a signature to one use, as with ML-DSA:

>>> signature = sig.sign(keys.secret_key, b"hello", context=b"login")
>>> sig.verify(keys.public_key, b"hello", signature, context=b"login")
True
>>> sig.verify(keys.public_key, b"hello", signature, context=b"payment")
False

Look up by name
===============

>>> coinlattice.get_signature("SLH-DSA-SHAKE-256f")
<coinlattice.Signature SLH-DSA-SHAKE-256f>
