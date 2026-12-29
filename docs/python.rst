==========
Python API
==========

Everything is available from the top-level ``coinlattice`` package.

Key encapsulation
=================

.. autoclass:: coinlattice.KEM
    :members:

.. py:data:: coinlattice.ML_KEM_512

    ML-KEM-512 (:class:`KEM`), security level 1.

.. py:data:: coinlattice.ML_KEM_768

    ML-KEM-768 (:class:`KEM`), security level 3.

.. py:data:: coinlattice.ML_KEM_1024

    ML-KEM-1024 (:class:`KEM`), security level 5.

.. py:data:: coinlattice.KEMS

    Every KEM by its standard name: ``{"ML-KEM-512": ML_KEM_512, "ML-KEM-768": ML_KEM_768, "ML-KEM-1024": ML_KEM_1024}``.

.. autofunction:: coinlattice.get_kem

Signatures
==========

.. autoclass:: coinlattice.Signature
    :members:

.. py:data:: coinlattice.ML_DSA_44

    ML-DSA-44 (:class:`Signature`), security level 2.

.. py:data:: coinlattice.ML_DSA_65

    ML-DSA-65 (:class:`Signature`), security level 3.

.. py:data:: coinlattice.ML_DSA_87

    ML-DSA-87 (:class:`Signature`), security level 5.

.. py:data:: coinlattice.SLH_DSA_SHA2_128S

    SLH-DSA-SHA2-128s (:class:`Signature`), security level 1.

.. py:data:: coinlattice.SLH_DSA_SHA2_128F

    SLH-DSA-SHA2-128f (:class:`Signature`), security level 1.

.. py:data:: coinlattice.SLH_DSA_SHA2_192S

    SLH-DSA-SHA2-192s (:class:`Signature`), security level 3.

.. py:data:: coinlattice.SLH_DSA_SHA2_192F

    SLH-DSA-SHA2-192f (:class:`Signature`), security level 3.

.. py:data:: coinlattice.SLH_DSA_SHA2_256S

    SLH-DSA-SHA2-256s (:class:`Signature`), security level 5.

.. py:data:: coinlattice.SLH_DSA_SHA2_256F

    SLH-DSA-SHA2-256f (:class:`Signature`), security level 5.

.. py:data:: coinlattice.SLH_DSA_SHAKE_128S

    SLH-DSA-SHAKE-128s (:class:`Signature`), security level 1.

.. py:data:: coinlattice.SLH_DSA_SHAKE_128F

    SLH-DSA-SHAKE-128f (:class:`Signature`), security level 1.

.. py:data:: coinlattice.SLH_DSA_SHAKE_192S

    SLH-DSA-SHAKE-192s (:class:`Signature`), security level 3.

.. py:data:: coinlattice.SLH_DSA_SHAKE_192F

    SLH-DSA-SHAKE-192f (:class:`Signature`), security level 3.

.. py:data:: coinlattice.SLH_DSA_SHAKE_256S

    SLH-DSA-SHAKE-256s (:class:`Signature`), security level 5.

.. py:data:: coinlattice.SLH_DSA_SHAKE_256F

    SLH-DSA-SHAKE-256f (:class:`Signature`), security level 5.

.. py:data:: coinlattice.FALCON_512

    Falcon-512 (:class:`Signature`), NIST round 3, security level 1.

.. py:data:: coinlattice.FALCON_1024

    Falcon-1024 (:class:`Signature`), NIST round 3, security level 5.

.. py:data:: coinlattice.SIGNATURES

    Every signature scheme by its standard name, the three ML-DSA, twelve SLH-DSA and two Falcon parameter sets:
    ``{"ML-DSA-44": ML_DSA_44, ..., "Falcon-1024": FALCON_1024}``.

.. autofunction:: coinlattice.get_signature

Common
======

.. autoclass:: coinlattice.KeyPair
    :members:

.. autoexception:: coinlattice.CoinLatticeError

.. autofunction:: coinlattice.version
