import platform
import sysconfig

from setuptools import setup

# Metadata lives in pyproject.toml; this file wires in the cffi build.
#
# On CPython the extension uses only the stable ABI (abi3), so one wheel
# works on Python 3.10 and every newer version. Free-threaded builds and
# PyPy don't support abi3 and get version-specific wheels instead.
options = {}
if platform.python_implementation() == "CPython" and not sysconfig.get_config_var("Py_GIL_DISABLED"):
    options["bdist_wheel"] = {"py_limited_api": "cp310"}

setup(cffi_modules=["python/build_ffi.py:ffi"], options=options)
