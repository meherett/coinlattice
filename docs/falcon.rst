=================
Falcon (round 3)
=================

Falcon signs messages with NTRU lattices (hash-and-sign). Of the post-quantum signatures it has the smallest public
keys and signatures together, which is why blockchains pick it: Tron's draft TIP-899 (live on its Nile testnet) and
Algorand's ``falcon_verify`` both use Falcon.

.. note::

    This is Falcon as submitted to NIST in round 3 (version 1.2), the format chains use today. NIST is standardizing
    it as FN-DSA (FIPS 206), which isn't published yet and will differ. FN-DSA will come as separate parameter sets,
    so Falcon keys and signatures made with coinlattice stay valid.

.. list-table::
   :widths: 30 15 15 15 20
   :header-rows: 1

   * - Parameter
     - Security level
     - Public key
     - Secret key
     - Signature
   * - ``FALCON_512``
     - 1
     - 897 bytes
     - 1,281 bytes
     - 666 bytes
   * - ``FALCON_1024``
     - 5
     - 1,793 bytes
     - 2,305 bytes
     - 1,280 bytes

Key pair
========

The seed is 48 bytes (``sig.seed_bytes``), fed to SHAKE256 as in the reference key generation, the same way the
official known-answer tests do it. The same seed always gives the same key pair, on every platform: Falcon's floating
point arithmetic is emulated with integers, so it doesn't depend on the CPU or compiler. Without a seed, one is drawn
from the operating system's secure random source.

>>> import coinlattice
>>> sig = coinlattice.FALCON_512
>>> sig.seed_bytes
48
>>> keys = sig.keypair(seed=bytes(48))
>>> keys.public_key[:16].hex()
'09128e02836747f80082aef4f540c690'

Keys use the reference encodings: the public key starts with the byte ``0x09`` (``0x0A`` for Falcon-1024) and the
secret key with ``0x59`` (``0x5A``).

Signing and verifying
=====================

Every signature uses fresh randomness (48 bytes), so two signatures of the same message differ. Both verify. Falcon has
no deterministic variant and no context string, so ``deterministic=True`` and ``context`` raise ``ValueError``.

>>> signature = sig.sign(keys.secret_key, b"hello")
>>> len(signature)
666
>>> sig.verify(keys.public_key, b"hello", signature)
True
>>> sig.verify(keys.public_key, b"hello!", signature)
False

Signatures come in Falcon's padded format, a fixed length. Removing the trailing zero bytes gives the shorter
compressed format, which ``verify()`` accepts too:

>>> compressed = signature.rstrip(b"\x00")
>>> len(compressed) < len(signature)
True
>>> sig.verify(keys.public_key, b"hello", compressed)
True

Tron's draft TIP-899, for example, uses the compressed signature and the public key without its first byte
(``keys.public_key[1:]``).

Look up by name
===============

>>> coinlattice.get_signature("Falcon-1024")
<coinlattice.Signature Falcon-1024>
