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

.. py:data:: coinlattice.SIGNATURES

    Every signature scheme by its standard name: ``{"ML-DSA-44": ML_DSA_44, "ML-DSA-65": ML_DSA_65, "ML-DSA-87": ML_DSA_87}``.

.. autofunction:: coinlattice.get_signature

Common
======

.. autoclass:: coinlattice.KeyPair
    :members:

.. autoexception:: coinlattice.CoinLatticeError

.. autofunction:: coinlattice.version
