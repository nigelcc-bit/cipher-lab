"""Proof of reserves (liabilities side): a Merkle sum tree.

Each node holds (hash, sum). Leaves are (customer id, balance); a parent is
    hash = SHA256(0x01 || NODE_TAG || left_hash || left_sum || right_hash || right_sum)
    sum  = left_sum + right_sum
and a leaf hash is SHA256(0x00 || LEAF_TAG || len(id) || id || balance). The
0x00 / 0x01 prefixes and the split at the largest power of two below n are
Lab 1's RFC 6962 rules (``cipherlab.hashing.merkle``), so a node can never
pass for a leaf and no leaf is duplicated. The root (hash, sum) commits to
every balance and to total liabilities. A customer checks their own balance
with an inclusion proof: the sibling (hash, sum) at each level.

Negative balances break this: a fake account with a negative balance cuts the
reported total while every real customer's proof still verifies. The fix:
the builder rejects negative values, and a strict verifier checks that every
sum on its path is non-negative and no smaller than its child.

Learning code only. This shows liabilities only, not that the exchange holds
or controls matching assets.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

from cipherlab.hashing.merkle import _split

LEAF_TAG = b"cipherlab/por/leaf/v1"
NODE_TAG = b"cipherlab/por/node/v1"
SUM_BYTES = 16  # signed, so the vulnerable variant can represent a negative sum


def _enc_sum(v: int) -> bytes:
    return v.to_bytes(SUM_BYTES, "big", signed=True)


def leaf_node(customer_id: bytes, balance: int) -> tuple[bytes, int]:
    h = hashlib.sha256(b"\x00" + LEAF_TAG + len(customer_id).to_bytes(2, "big") + customer_id + _enc_sum(balance)).digest()
    return h, balance


def parent_node(left: tuple[bytes, int], right: tuple[bytes, int]) -> tuple[bytes, int]:
    lh, ls = left
    rh, rs = right
    h = hashlib.sha256(b"\x01" + NODE_TAG + lh + _enc_sum(ls) + rh + _enc_sum(rs)).digest()
    return h, ls + rs


class SumTree:
    """A Merkle sum tree over (customer_id, balance) leaves."""

    def __init__(self, leaves: Sequence[tuple[bytes, int]], *, allow_negative: bool = False):
        if not leaves:
            raise ValueError("no leaves")
        if not allow_negative and any(b < 0 for _, b in leaves):
            raise ValueError("negative balance rejected")
        self.leaves = [(bytes(c), int(b)) for c, b in leaves]
        self._nodes = [leaf_node(c, b) for c, b in self.leaves]

    def _root(self, lo: int, hi: int) -> tuple[bytes, int]:
        if hi - lo == 1:
            return self._nodes[lo]
        k = _split(hi - lo)
        return parent_node(self._root(lo, lo + k), self._root(lo + k, hi))

    def root(self) -> tuple[bytes, int]:
        """(root hash, total liabilities)."""
        return self._root(0, len(self._nodes))

    def inclusion_proof(self, i: int) -> list[tuple[bytes, int, bool]]:
        """Siblings from the leaf up: (sibling_hash, sibling_sum, sibling_is_left)."""
        if not 0 <= i < len(self._nodes):
            raise IndexError(i)
        path = []
        lo, hi, m = 0, len(self._nodes), i
        while hi - lo > 1:
            k = _split(hi - lo)
            if m < k:
                sh, ss = self._root(lo + k, hi)
                path.append((sh, ss, False))
                hi = lo + k
            else:
                sh, ss = self._root(lo, lo + k)
                path.append((sh, ss, True))
                lo, m = lo + k, m - k
        return path[::-1]


def build(liabilities: Sequence[tuple[bytes, int]], *, allow_negative: bool = False) -> SumTree:
    return SumTree(liabilities, allow_negative=allow_negative)


def verify_inclusion(leaf: tuple[bytes, int], proof: Sequence[tuple[bytes, int, bool]], root: tuple[bytes, int],
                     *, strict: bool = True) -> bool:
    """Recompute the root from a customer's (id, balance) and their proof.

    With ``strict`` (the fix), also require the balance and every sibling sum
    to be non-negative, and every parent sum to be no smaller than its child.
    """
    node = leaf_node(*leaf)
    if strict and node[1] < 0:
        return False
    for sh, ss, sibling_is_left in proof:
        if strict and ss < 0:
            return False
        parent = parent_node((sh, ss), node) if sibling_is_left else parent_node(node, (sh, ss))
        if strict and (parent[1] < node[1] or parent[1] < 0):
            return False
        node = parent
    return node == tuple(root)
