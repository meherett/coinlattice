======================
Installing coinlattice
======================

The easiest way to install ``coinlattice`` is via pip:

::

    pip install coinlattice

Prebuilt wheels are published for Linux (x86_64, aarch64; manylinux and musllinux), Windows (x64, ARM64) and macOS
(Intel, Apple Silicon). Each wheel uses the stable ABI (abi3), so the same file works on Python 3.10 and every newer
version.

After you have installed, check the version of the C library:

>>> import coinlattice
>>> coinlattice.version()
'0.3.0'

From source
===========

On other platforms pip builds from the source package, which needs a C compiler. To build from a clone of the
repository:

::

    git clone https://github.com/meherett/coinlattice.git
    cd coinlattice
    pip install -e .[tests,docs]

The C library on its own builds with CMake, see :doc:`c`.

Documentation
=============

To build this documentation locally:

::

    pip install -e .[docs]
    sphinx-build docs docs/_build/html
