"""Python API over the coinlattice C library."""

import secrets
from typing import Dict, NamedTuple, Optional, Tuple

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

KEM_SEED_BYTES = 64
KEM_COINS_BYTES = 32
SHARED_SECRET_BYTES = 32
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


class KEM:
    """A key encapsulation mechanism (one ML-KEM parameter set)."""

    def __init__(self, alg: int):
        name = lib.coinlattice_kem_name(alg)
        if name == ffi.NULL:
            raise ValueError("unknown KEM algorithm %r" % (alg,))
        self._alg = alg
        self.name = ffi.string(name).decode()
        self.public_key_bytes = lib.coinlattice_kem_public_key_bytes(alg)
        self.secret_key_bytes = lib.coinlattice_kem_secret_key_bytes(alg)
        self.ciphertext_bytes = lib.coinlattice_kem_ciphertext_bytes(alg)
        self.seed_bytes = KEM_SEED_BYTES
        self.shared_secret_bytes = SHARED_SECRET_BYTES

    def __repr__(self) -> str:
        return "<coinlattice.KEM %s>" % self.name

    def keypair(self, seed: Optional[bytes] = None) -> KeyPair:
        """Generate a key pair.

        ``seed`` is the 64-byte value ``d || z`` of FIPS 203. The same seed
        always gives the same key pair. Without a seed, one is drawn from the
        operating system's secure random source.
        """
        seed = secrets.token_bytes(KEM_SEED_BYTES) if seed is None else _bytes(seed, "seed", KEM_SEED_BYTES)
        pk = ffi.new("uint8_t[]", self.public_key_bytes)
        sk = ffi.new("uint8_t[]", self.secret_key_bytes)
        _check(lib.coinlattice_kem_keypair(self._alg, pk, sk, seed))
        return KeyPair(bytes(ffi.buffer(pk)), bytes(ffi.buffer(sk)))

    def encaps(self, public_key: bytes, coins: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        """Encapsulate to ``public_key``. Returns ``(ciphertext, shared_secret)``.

        ``coins`` (32 bytes) fixes the encapsulation randomness and exists for
        test vectors; leave it out in normal use.
        """
        public_key = _bytes(public_key, "public_key", self.public_key_bytes)
        coins = secrets.token_bytes(KEM_COINS_BYTES) if coins is None else _bytes(coins, "coins", KEM_COINS_BYTES)
        ct = ffi.new("uint8_t[]", self.ciphertext_bytes)
        ss = ffi.new("uint8_t[]", SHARED_SECRET_BYTES)
        _check(lib.coinlattice_kem_encaps(self._alg, ct, ss, public_key, coins))
        return bytes(ffi.buffer(ct)), bytes(ffi.buffer(ss))

    def decaps(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        """Recover the shared secret from ``ciphertext``."""
        secret_key = _bytes(secret_key, "secret_key", self.secret_key_bytes)
        ciphertext = _bytes(ciphertext, "ciphertext", self.ciphertext_bytes)
        ss = ffi.new("uint8_t[]", SHARED_SECRET_BYTES)
        _check(lib.coinlattice_kem_decaps(self._alg, ss, ciphertext, secret_key))
        return bytes(ffi.buffer(ss))


class Signature:
    """A signature scheme (one ML-DSA, SLH-DSA or Falcon parameter set)."""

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
        # Falcon has no context string and no deterministic signing.
        self._falcon = self.name.startswith("Falcon")

    def __repr__(self) -> str:
        return "<coinlattice.Signature %s>" % self.name

    def keypair(self, seed: Optional[bytes] = None) -> KeyPair:
        """Generate a key pair.

        ``seed`` is ``xi`` (32 bytes) for ML-DSA, and
        ``SK.seed || SK.prf || PK.seed`` (``seed_bytes`` long) for SLH-DSA,
        and 48 bytes for Falcon.
        The same seed always gives the same key pair. Without a seed, one is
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

        Falcon has no context string and no deterministic variant. Its
        signatures are in the padded format (``signature_bytes`` long);
        removing the trailing zero bytes gives the compressed format.
        """
        secret_key = _bytes(secret_key, "secret_key", self.secret_key_bytes)
        message = _bytes(message, "message")
        context = _bytes(context, "context")
        if len(context) > MAX_CONTEXT_BYTES:
            raise ValueError("context must be at most %d bytes" % MAX_CONTEXT_BYTES)
        if self._falcon and context:
            raise ValueError("%s has no context string" % self.name)
        if self._falcon and deterministic:
            raise ValueError("%s has no deterministic signing" % self.name)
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
        """Return True if ``signature`` is valid for ``message`` and ``context``.

        Falcon also accepts signatures in the compressed format.
        """
        public_key = _bytes(public_key, "public_key", self.public_key_bytes)
        message = _bytes(message, "message")
        signature = _bytes(signature, "signature")
        context = _bytes(context, "context")
        if self._falcon and context:
            raise ValueError("%s has no context string" % self.name)
        code = lib.coinlattice_sig_verify(
            self._alg, signature, len(signature), message, len(message), context, len(context), public_key
        )
        if code == _OK:
            return True
        if code == _ERR_INVALID_SIGNATURE:
            return False
        raise CoinLatticeError(code)


ML_KEM_512 = KEM(1)
ML_KEM_768 = KEM(2)
ML_KEM_1024 = KEM(3)

ML_DSA_44 = Signature(1)
ML_DSA_65 = Signature(2)
ML_DSA_87 = Signature(3)
SLH_DSA_SHA2_128S = Signature(10)
SLH_DSA_SHA2_128F = Signature(11)
SLH_DSA_SHA2_192S = Signature(12)
SLH_DSA_SHA2_192F = Signature(13)
SLH_DSA_SHA2_256S = Signature(14)
SLH_DSA_SHA2_256F = Signature(15)
SLH_DSA_SHAKE_128S = Signature(20)
SLH_DSA_SHAKE_128F = Signature(21)
SLH_DSA_SHAKE_192S = Signature(22)
SLH_DSA_SHAKE_192F = Signature(23)
SLH_DSA_SHAKE_256S = Signature(24)
SLH_DSA_SHAKE_256F = Signature(25)
FALCON_512 = Signature(30)
FALCON_1024 = Signature(31)

KEMS: Dict[str, KEM] = {k.name: k for k in (ML_KEM_512, ML_KEM_768, ML_KEM_1024)}

SIGNATURES: Dict[str, Signature] = {
    s.name: s
    for s in (
        ML_DSA_44,
        ML_DSA_65,
        ML_DSA_87,
        SLH_DSA_SHA2_128S,
        SLH_DSA_SHA2_128F,
        SLH_DSA_SHA2_192S,
        SLH_DSA_SHA2_192F,
        SLH_DSA_SHA2_256S,
        SLH_DSA_SHA2_256F,
        SLH_DSA_SHAKE_128S,
        SLH_DSA_SHAKE_128F,
        SLH_DSA_SHAKE_192S,
        SLH_DSA_SHAKE_192F,
        SLH_DSA_SHAKE_256S,
        SLH_DSA_SHAKE_256F,
        FALCON_512,
        FALCON_1024,
    )
}


def get_kem(name: str) -> KEM:
    """Look up a KEM by its standard name, e.g. ``"ML-KEM-768"``."""
    try:
        return KEMS[name]
    except KeyError:
        raise ValueError("unknown KEM %r; choose from %s" % (name, ", ".join(KEMS))) from None


def get_signature(name: str) -> Signature:
    """Look up a signature scheme by its standard name, e.g. ``"ML-DSA-65"``."""
    try:
        return SIGNATURES[name]
    except KeyError:
        raise ValueError(
            "unknown signature scheme %r; choose from %s" % (name, ", ".join(SIGNATURES))
        ) from None
