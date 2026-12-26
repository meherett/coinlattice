"""Python API over the coinlattice C library."""

import secrets
from typing import Dict, NamedTuple, Optional

from ._coinlattice import ffi, lib

_OK = 0
_ERR_INVALID_SIGNATURE = -5
_ERRORS = {
    -1: "internal failure",
    -2: "unknown algorithm",
    -3: "invalid argument",
    -4: "invalid key",
    -5: "invalid signature",
}

MAX_CONTEXT_BYTES = 255


class CoinLatticeError(Exception):
    """Raised when the C library reports a failure."""

    def __init__(self, code: int):
        self.code = code
        super().__init__(_ERRORS.get(code, "error %d" % code))


class KeyPair(NamedTuple):
    public_key: bytes
    secret_key: bytes


def _check(code: int) -> None:
    if code != _OK:
        raise CoinLatticeError(code)


def _bytes(value, name: str, length: Optional[int] = None) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError("%s must be bytes" % name)
    value = bytes(value)
    if length is not None and len(value) != length:
        raise ValueError("%s must be %d bytes, got %d" % (name, length, len(value)))
    return value


def version() -> str:
    """Version of the underlying C library."""
    return ffi.string(lib.coinlattice_version()).decode()


class Signature:
    """A signature scheme (one ML-DSA parameter set)."""

    def __init__(self, alg: int):
        name = lib.coinlattice_sig_name(alg)
        if name == ffi.NULL:
            raise ValueError("unknown signature algorithm %r" % (alg,))
        self._alg = alg
        self.name = ffi.string(name).decode()
        self.public_key_bytes = lib.coinlattice_sig_public_key_bytes(alg)
        self.secret_key_bytes = lib.coinlattice_sig_secret_key_bytes(alg)
        self.signature_bytes = lib.coinlattice_sig_signature_bytes(alg)
        self.seed_bytes = lib.coinlattice_sig_seed_bytes(alg)
        self.random_bytes = lib.coinlattice_sig_random_bytes(alg)

    def __repr__(self) -> str:
        return "<coinlattice.Signature %s>" % self.name

    def keypair(self, seed: Optional[bytes] = None) -> KeyPair:
        """Generate a key pair.

        ``seed`` is ``xi`` (32 bytes) of FIPS 204. The same seed always gives the same key pair. Without a seed, one is
        drawn from the operating system's secure random source.
        """
        seed = secrets.token_bytes(self.seed_bytes) if seed is None else _bytes(seed, "seed", self.seed_bytes)
        pk = ffi.new("uint8_t[]", self.public_key_bytes)
        sk = ffi.new("uint8_t[]", self.secret_key_bytes)
        _check(lib.coinlattice_sig_keypair(self._alg, pk, sk, seed))
        return KeyPair(bytes(ffi.buffer(pk)), bytes(ffi.buffer(sk)))

    def sign(
        self,
        secret_key: bytes,
        message: bytes,
        context: bytes = b"",
        *,
        deterministic: bool = False,
        rnd: Optional[bytes] = None,
    ) -> bytes:
        """Sign ``message`` with an optional context string (max 255 bytes).

        By default the hedged variant is used, with fresh randomness for every
        signature. ``deterministic=True`` selects the deterministic variant.
        ``rnd`` fixes the signing randomness and exists for test vectors.
        """
        secret_key = _bytes(secret_key, "secret_key", self.secret_key_bytes)
        message = _bytes(message, "message")
        context = _bytes(context, "context")
        if len(context) > MAX_CONTEXT_BYTES:
            raise ValueError("context must be at most %d bytes" % MAX_CONTEXT_BYTES)
        if deterministic:
            if rnd is not None:
                raise ValueError("rnd cannot be combined with deterministic=True")
            rnd_arg = ffi.NULL
        else:
            rnd_arg = secrets.token_bytes(self.random_bytes) if rnd is None else _bytes(rnd, "rnd", self.random_bytes)
        sig = ffi.new("uint8_t[]", self.signature_bytes)
        _check(
            lib.coinlattice_sig_sign(
                self._alg, sig, message, len(message), context, len(context), secret_key, rnd_arg
            )
        )
        return bytes(ffi.buffer(sig))

    def verify(self, public_key: bytes, message: bytes, signature: bytes, context: bytes = b"") -> bool:
        """Return True if ``signature`` is valid for ``message`` and ``context``."""
        public_key = _bytes(public_key, "public_key", self.public_key_bytes)
        message = _bytes(message, "message")
        signature = _bytes(signature, "signature")
        context = _bytes(context, "context")
        code = lib.coinlattice_sig_verify(
            self._alg, signature, len(signature), message, len(message), context, len(context), public_key
        )
        if code == _OK:
            return True
        if code == _ERR_INVALID_SIGNATURE:
            return False
        raise CoinLatticeError(code)


ML_DSA_44 = Signature(1)
ML_DSA_65 = Signature(2)
ML_DSA_87 = Signature(3)

SIGNATURES: Dict[str, Signature] = {s.name: s for s in (ML_DSA_44, ML_DSA_65, ML_DSA_87)}


def get_signature(name: str) -> Signature:
    """Look up a signature scheme by its standard name, e.g. ``"ML-DSA-65"``."""
    try:
        return SIGNATURES[name]
    except KeyError:
        raise ValueError(
            "unknown signature scheme %r; choose from %s" % (name, ", ".join(SIGNATURES))
        ) from None
