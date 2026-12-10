"""Block building: greedy fee-rate packing, exact knapsack, and parents-first (CPFP) packages.

A block is a 0/1 knapsack: pick transactions to maximise total fee with total
vsize at most the block limit. Miners use a greedy rule: take the highest fee
rate (sat/vB) first. Greedy is near-optimal when transactions are small next
to the block, and can leave fees on the table when they are large (labs/09
experiment 1).

Parents first: a child that spends an unconfirmed parent's output can only be
included with (after) its parent. Greedy scores each transaction by the fee
rate of its *ancestor package* (itself plus its not-yet-included ancestors),
so a high-fee child pulls in a low-fee parent: child-pays-for-parent (CPFP).
This is a simplification of Bitcoin Core's ancestor-feerate mining: no
descendant limits, no cluster linearisation.

Learning code and simulations only.
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import combinations

import numpy as np


@dataclass(frozen=True)
class Tx:
    id: str
    vsize: int
    fee: int
    parent: str | None = None

    @property
    def feerate(self) -> float:
        return self.fee / self.vsize


@dataclass
class Block:
    txs: list[Tx]

    @property
    def fee(self) -> int:
        return sum(t.fee for t in self.txs)

    @property
    def vsize(self) -> int:
        return sum(t.vsize for t in self.txs)


def _ancestors(tx: Tx, by_id: dict[str, Tx], included: set[str]) -> list[Tx]:
    """tx's ancestors not yet included, oldest first, then tx itself."""
    chain = [tx]
    while chain[-1].parent is not None and chain[-1].parent not in included:
        parent = by_id.get(chain[-1].parent)
        if parent is None:  # parent unknown (e.g. already confirmed): nothing to add
            break
        chain.append(parent)
    return chain[::-1]


def build_greedy(mempool: list[Tx], block_vbytes: int, packages: bool = True) -> Block:
    """Fill a block by fee rate.

    packages=True: repeatedly take the transaction whose ancestor package has
    the highest package fee rate, adding the package parents first; a package
    that does not fit is skipped and the next best is tried.
    packages=False: sort by each transaction's own fee rate; a child whose
    parent is not already in the block is skipped (no CPFP).
    """
    by_id = {t.id: t for t in mempool}
    included: set[str] = set()
    out: list[Tx] = []
    room = block_vbytes
    if not packages:
        for t in sorted(mempool, key=lambda t: (-t.feerate, t.id)):
            if t.parent is not None and t.parent in by_id and t.parent not in included:
                continue
            if t.vsize <= room:
                out.append(t)
                included.add(t.id)
                room -= t.vsize
        return Block(out)
    skipped: set[str] = set()
    while True:
        best, best_rate = None, -1.0
        for t in mempool:
            if t.id in included or t.id in skipped:
                continue
            pkg = _ancestors(t, by_id, included)
            rate = sum(p.fee for p in pkg) / sum(p.vsize for p in pkg)
            if rate > best_rate or (rate == best_rate and best is not None and t.id < best[-1].id):
                best, best_rate = pkg, rate
        if best is None:
            return Block(out)
        size = sum(p.vsize for p in best)
        if size <= room:
            for p in best:
                out.append(p)
                included.add(p.id)
            room -= size
        else:
            skipped.add(best[-1].id)


def build_optimal(mempool: list[Tx], block_vbytes: int) -> Block:
    """Exact maximum-fee block. Small mempools only.

    Without parents: 0/1 knapsack by dynamic programming over capacity
    (O(n x block_vbytes)). With parents: exhaustive search over the subsets
    that contain every included transaction's parent (n <= 20).
    """
    if any(t.parent is not None for t in mempool):
        return _optimal_with_parents(mempool, block_vbytes)
    n, cap = len(mempool), block_vbytes
    best = np.zeros(cap + 1, dtype=np.int64)
    take = np.zeros((n, cap + 1), dtype=bool)
    for i, t in enumerate(mempool):
        if t.vsize > cap:
            continue
        cand = best[: cap + 1 - t.vsize] + t.fee
        better = cand > best[t.vsize:]
        take[i, t.vsize:] = better
        best[t.vsize:] = np.where(better, cand, best[t.vsize:])
    chosen, w = [], cap
    for i in range(n - 1, -1, -1):
        if take[i, w]:
            chosen.append(mempool[i])
            w -= mempool[i].vsize
    return Block(chosen[::-1])


def _optimal_with_parents(mempool: list[Tx], block_vbytes: int) -> Block:
    if len(mempool) > 20:
        raise ValueError("exhaustive search is for n <= 20")
    ids = {t.id for t in mempool}
    best: tuple[int, tuple[Tx, ...]] = (0, ())
    for r in range(len(mempool) + 1):
        for combo in combinations(mempool, r):
            chosen = {t.id for t in combo}
            if any(t.parent in ids and t.parent not in chosen for t in combo):
                continue
            if sum(t.vsize for t in combo) > block_vbytes:
                continue
            fee = sum(t.fee for t in combo)
            if fee > best[0]:
                best = (fee, combo)
    # order parents first
    by_id = {t.id: t for t in best[1]}
    ordered, seen = [], set()
    for t in best[1]:
        for p in _ancestors(t, by_id, seen):
            if p.id not in seen:
                ordered.append(p)
                seen.add(p.id)
    return Block(ordered)
