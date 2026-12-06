"""An XMSS-style many-time signature: 2^h WOTS key pairs under one Merkle root.

- Leaves: the 2^h WOTS public keys (each compressed to 32 bytes), in Lab 1's
  RFC 6962-style ``MerkleTree``. The public key is the root.
- To sign message M with leaf i: pick 32 random bytes r, set the digest
  D = SHA256(r || root || i || M), sign D with WOTS key i, and attach the
  authentication path from leaf i to the root.
- Layout (as in RFC 8391's XMSS): 4-byte index || r (32) || WOTS signature
  (len x 32) || authentication path (h x 32). For h = 10 and w = 16 that is
  4 + 32 + 2144 + 320 = 2,500 bytes.

The scheme is STATEFUL: each signature must use a fresh leaf. The signer
refuses to sign once every leaf is used and refuses to reuse an index. Losing
the state (restoring an old backup) silently reuses leaves; see the lesson test.

WOTS+-style and Lab 1's tree: not byte-compatible with RFC 8391.
Learning code only.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass

from cipherlab.hashing.merkle import MerkleTree

from .ots import (
    HashCounter,
    wots_compress_public,
    wots_keygen,
    wots_public_from_sig,
    wots_sign,
)


def _digest(r: bytes, root: bytes, index: int, message: bytes) -> bytes:
    return hashlib.sha256(r + root + index.to_bytes(4, "big") + message).digest()


@dataclass
class MerkleSignature:
    index: int
    r: bytes
    wots_sig: list[bytes]
    auth_path: list[bytes]

    def serialize(self) -> bytes:
        return self.index.to_bytes(4, "big") + self.r + b"".join(self.wots_sig) + b"".join(self.auth_path)


class MerkleSigner:
    """Holds 2^h WOTS keys and the index of the next unused leaf (the state)."""

    def __init__(self, h: int, w: int = 16, rng=None):
        self.h, self.w = h, w
        self._rng = rng
        self.counter = HashCounter()
        self.keys = [wots_keygen(w, rng, self.counter) for _ in range(2**h)]
        self.leaves = [wots_compress_public(k.public) for k in self.keys]
        self.tree = MerkleTree(self.leaves)
        self.root = self.tree.root()
        self.next_index = 0
        self.used: set[int] = set()

    @property
    def remaining(self) -> int:
        return 2**self.h - self.next_index

    def sign(self, message: bytes, index: int | None = None) -> MerkleSignature:
        """Sign with the next unused leaf (or ``index``, which must be unused)."""
        i = self.next_index if index is None else index
        if i >= 2**self.h:
            raise RuntimeError("all one-time keys are used; this key pair can sign no more")
        if i in self.used:
            raise RuntimeError(f"leaf {i} was already used; refusing to reuse a one-time key")
        r = self._rng.randbytes(32) if self._rng is not None else secrets.token_bytes(32)
        sig = wots_sign(self.keys[i], _digest(r, self.root, i, message), self.counter)
        self.used.add(i)
        self.next_index = max(self.next_index, i + 1)
        return MerkleSignature(i, r, sig, self.tree.proof(i))


def verify(root: bytes, message: bytes, sig: MerkleSignature, h: int, w: int = 16) -> bool:
    """Recover the WOTS public key from the signature, then check its leaf against the root."""
    if not 0 <= sig.index < 2**h or len(sig.auth_path) != h:
        return False
    try:
        public = wots_public_from_sig(sig.wots_sig, _digest(sig.r, root, sig.index, message), w)
    except ValueError:
        return False
    return MerkleTree.verify(wots_compress_public(public), sig.index, 2**h, sig.auth_path, root)
