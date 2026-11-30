"""Merkle trees: a safe RFC 6962 version and a Bitcoin-style version.

The two exist side by side so the difference is the lesson.

``MerkleTree`` (RFC 6962, Section 2.1, "Merkle Hash Trees"):
    leaf hash  = SHA256(0x00 || data)
    node hash  = SHA256(0x01 || left || right)
    For n > 1 leaves, split at k = the largest power of two strictly less than n:
    root(D[0:n]) = node(root(D[0:k]), root(D[k:n])). No leaf is ever duplicated.

``bitcoin_style_root``:
    Each leaf is double-SHA-256 hashed (as a Bitcoin txid is), each pair is
    combined with double SHA-256 of ``left || right`` with no prefix, and when
    a level has an odd number of nodes the last one is paired with itself.
    That duplication rule means [a, b, c] and [a, b, c, c] share a root, which
    is the ambiguity behind CVE-2012-2459. Lack of a leaf/node prefix means a
    64-byte leaf can pose as an internal node.

Learning code only.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def leaf_hash(data: bytes) -> bytes:
    return _sha256(LEAF_PREFIX + data)


def node_hash(left: bytes, right: bytes) -> bytes:
    return _sha256(NODE_PREFIX + left + right)


def _split(n: int) -> int:
    """Largest power of two strictly less than n (n >= 2)."""
    return 1 << ((n - 1).bit_length() - 1)


class MerkleTree:
    """RFC 6962-style Merkle tree over a list of byte strings."""

    def __init__(self, leaves: Sequence[bytes]):
        self._leaf_hashes = [leaf_hash(bytes(d)) for d in leaves]

    def __len__(self) -> int:
        return len(self._leaf_hashes)

    def _root(self, lo: int, hi: int) -> bytes:
        n = hi - lo
        if n == 0:
            return _sha256(b"")  # RFC 6962: the hash of an empty list
        if n == 1:
            return self._leaf_hashes[lo]
        k = _split(n)
        return node_hash(self._root(lo, lo + k), self._root(lo + k, hi))

    def root(self) -> bytes:
        return self._root(0, len(self))

    def proof(self, index: int) -> list[bytes]:
        """Audit path for leaf ``index``, ordered from the leaf up to the root (RFC 6962, 2.1.1)."""
        if not 0 <= index < len(self):
            raise IndexError(index)
        path: list[bytes] = []
        lo, hi, m = 0, len(self), index
        # Walk from the root down, collecting siblings; reverse at the end.
        while hi - lo > 1:
            k = _split(hi - lo)
            if m < k:
                path.append(self._root(lo + k, hi))
                hi = lo + k
            else:
                path.append(self._root(lo, lo + k))
                lo, m = lo + k, m - k
        return path[::-1]

    @staticmethod
    def verify(leaf_data: bytes, index: int, n_leaves: int, proof: Sequence[bytes], root: bytes) -> bool:
        """Check that ``leaf_data`` sits at ``index`` in an ``n_leaves`` tree with this ``root``."""
        if not 0 <= index < n_leaves:
            return False

        def climb(h: bytes, m: int, n: int, path: Sequence[bytes]) -> bytes | None:
            # path is leaf-to-root; the last element is the sibling at this level.
            if n == 1:
                return h if not path else None
            if not path:
                return None
            k = _split(n)
            sibling = path[-1]
            if m < k:
                sub = climb(h, m, k, path[:-1])
                return None if sub is None else node_hash(sub, sibling)
            sub = climb(h, m - k, n - k, path[:-1])
            return None if sub is None else node_hash(sibling, sub)

        computed = climb(leaf_hash(bytes(leaf_data)), index, n_leaves, list(proof))
        return computed is not None and computed == root


def _dsha256(data: bytes) -> bytes:
    return _sha256(_sha256(data))


def bitcoin_style_root(leaves: Sequence[bytes]) -> bytes:
    """Bitcoin-style Merkle root: double SHA-256, no domain separation, duplicate odd last node."""
    if not leaves:
        raise ValueError("Bitcoin-style trees need at least one leaf")
    level = [_dsha256(bytes(d)) for d in leaves]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [_dsha256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]
