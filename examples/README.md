# Examples

Runnable scripts that show how to use coinlattice from Python. Install the
package first, then run any script from the repository root:

```
pip install coinlattice
```

| Example | What it shows |
|---|---|
| [`kyber.py`](kyber.py) | ML-KEM-768 key pair from a seed, encapsulation and decapsulation of a shared secret |
| [`dilithium.py`](dilithium.py) | ML-DSA-65 key pair from a seed, hedged and deterministic signing, verifying |
| [`sphincs.py`](sphincs.py) | SLH-DSA-SHA2-128s key pair from a seed, hedged and deterministic signing, verifying |
| [`falcon.py`](falcon.py) | Falcon-512 key pair from a seed, signing, verifying the padded and compressed formats |
| [`context.py`](context.py) | context strings binding a signature to one use |
| [`algorithms.py`](algorithms.py) | every parameter set with its seed, key, signature and ciphertext sizes |

### Kyber (ML-KEM)

ML-KEM (FIPS 203) lets two sides agree on a shared secret over an insecure
channel. The receiver makes a key pair from a 64-byte seed (`d || z`) and
publishes the public key. The sender **encapsulates** to that public key and
gets a ciphertext and a 32-byte shared secret. The receiver **decapsulates**
the ciphertext with the secret key and gets the same shared secret.

The key pair is deterministic: the same seed always gives the same key pair.
Encapsulation uses fresh randomness, so the ciphertext and the shared secret
differ on every run.

```
python examples/kyber.py
```

<details open>
  <summary>Output</summary><br/>

```shell
Algorithm: ML-KEM-768
Public Key: (1184 bytes)
Ciphertext: (1088 bytes)
Shared Secret: c7f62d3ea4f6681284d4cc0fa8674db693c214e9bf8e35bc39ec844d3d523217
Both sides agree: True
```
</details>

### Dilithium (ML-DSA)

ML-DSA (FIPS 204) signs messages. The script makes an ML-DSA-65 key pair from a
32-byte seed (`xi`) and shows that the same seed gives the same key pair.

It then signs a message twice with the default **hedged** variant: each
signature uses fresh randomness, so the two signatures differ, and both verify.
A tampered message does not verify. Finally, the **deterministic** variant
(`deterministic=True`) gives the same signature every time for the same key and
message.

```
python examples/dilithium.py
```

<details open>
  <summary>Output</summary><br/>

```shell
Algorithm: ML-DSA-65
Same seed, same key: True
Public Key: 48683d91978e31eb3dddb8b0473482d2b88a5f625949fd8f58a561e696bd4c27... (1952 bytes)
Secret Key: (4032 bytes)
Signature: 8a2bf12ca75a34adf71fa6a6dcee852554a2a8f4844a35ac34f928abd166b7a7... (3309 bytes)
Hedged signatures differ: True
Verify: True
Verify tampered message: False
Deterministic is repeatable: True
```
</details>

The signature shown differs on every run, because hedged signing uses fresh
randomness.

### SPHINCS+ (SLH-DSA)

SLH-DSA (FIPS 205) is a hash-based signature: its security rests only on the
hash function (SHA-2 or SHAKE), not on lattices. The script makes an
SLH-DSA-SHA2-128s key pair from a 48-byte seed (`SK.seed || SK.prf || PK.seed`)
and shows that the same seed gives the same key pair.

SLH-DSA keys are small (a 32-byte public key here) but signatures are large
(7,856 bytes). The script signs with the hedged and the deterministic variants,
like the ML-DSA example. The "s" (small) sets give shorter signatures, and the
"f" (fast) sets sign faster.

> The upstream slhdsa-c is still work in progress and isn't yet recommended for
> production; see the Security section of the [README](../README.md#security).

```
python examples/sphincs.py
```

<details open>
  <summary>Output</summary><br/>

```shell
Algorithm: SLH-DSA-SHA2-128s
Same seed, same key: True
Public Key: 202122232425262728292a2b2c2d2e2f990ce6298792b128846a8e4a3a68954c (32 bytes)
Secret Key: (64 bytes)
Signature: 697c999dfc04fc0d92108d273ec645fc3435803d4d795544c465545be83f2f12... (7856 bytes)
Hedged signatures differ: True
Verify: True
Verify tampered message: False
Deterministic is repeatable: True
```
</details>

The signature shown differs on every run, because hedged signing uses fresh
randomness.

### Falcon (FN-DSA)

Falcon (NIST round 3) is a lattice signature with small keys and signatures,
used by Tron (draft TIP-899, on its Nile testnet) and Algorand. The script makes
a Falcon-512 key pair from a 48-byte seed and shows that the same seed gives the
same key pair.

Falcon signing always uses fresh randomness: there is no deterministic variant
and no context string. Signatures come in the padded format (666 bytes for
Falcon-512); removing the trailing zero bytes gives the shorter compressed
format, and both verify.

> This is Falcon as chains use it today, not yet FN-DSA (FIPS 206), which NIST
> hasn't published.

```
python examples/falcon.py
```

<details open>
  <summary>Output</summary><br/>

```shell
Algorithm: Falcon-512
Same seed, same key: True
Public Key: 0962a91c087cc08a7968d830d4ea17662566f606055a39103741a3569b015529... (897 bytes)
Secret Key: (1281 bytes)
Signature: 39258f99a74536239ac9467e69a83659cdd6f6a9df60da585d2e5dee03b7630c... (666 bytes, padded)
Verify: True
Verify tampered message: False
Compressed: (655 bytes)
Verify compressed: True
```
</details>

The signature and its compressed length differ on every run, because signing
uses fresh randomness.

### Context Strings

A context string (0 to 255 bytes) binds an ML-DSA or SLH-DSA signature to one use, so a
signature made for one purpose can't be replayed for another. The script signs
a message with the context `wallet/transaction`, then verifies it with the same
context, with another context and with no context: only the same context
verifies. A context over 255 bytes is rejected.

```
python examples/context.py
```

<details open>
  <summary>Output</summary><br/>

```shell
Same context: True
Other context: False
No context: False
256-byte context rejected: ValueError
```
</details>

### Algorithms

Lists every parameter set coinlattice supports, with its seed, key, signature
and ciphertext sizes in bytes, looked up by standard name with
`get_signature()` and `get_kem()`.

```
python examples/algorithms.py
```

<details open>
  <summary>Output</summary><br/>

```shell
coinlattice 0.2.0

Signature               Seed  Public Key  Secret Key  Signature
ML-DSA-44                 32        1312        2560       2420
ML-DSA-65                 32        1952        4032       3309
ML-DSA-87                 32        2592        4896       4627
SLH-DSA-SHA2-128s         48          32          64       7856
SLH-DSA-SHA2-128f         48          32          64      17088
SLH-DSA-SHA2-192s         72          48          96      16224
SLH-DSA-SHA2-192f         72          48          96      35664
SLH-DSA-SHA2-256s         96          64         128      29792
SLH-DSA-SHA2-256f         96          64         128      49856
SLH-DSA-SHAKE-128s        48          32          64       7856
SLH-DSA-SHAKE-128f        48          32          64      17088
SLH-DSA-SHAKE-192s        72          48          96      16224
SLH-DSA-SHAKE-192f        72          48          96      35664
SLH-DSA-SHAKE-256s        96          64         128      29792
SLH-DSA-SHAKE-256f        96          64         128      49856
Falcon-512                48         897        1281        666
Falcon-1024               48        1793        2305       1280

KEM                     Seed  Public Key  Secret Key Ciphertext
ML-KEM-512                64         800        1632        768
ML-KEM-768                64        1184        2400       1088
ML-KEM-1024               64        1568        3168       1568
```
</details>
