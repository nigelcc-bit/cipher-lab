"""Mempool and fee-auction simulator, plus a simplified replace-by-fee rule.

Simulator (``simulate``): transactions arrive as a Poisson process with
uniform integer sizes and a chosen fee-rate distribution; blocks arrive as a
Poisson process with mean ``TARGET_SPACING`` = 600 s (Lab 5's
``cipherlab.btc.timing``). Each block takes waiting transactions in strict
fee-rate-bucket priority (highest bucket first, first come first served
inside a bucket) up to 1,000,000 vB, and stops at the first transaction that
does not fit (so up to one transaction's worth of space can go unused). It
records each transaction's wait and the backlog (waiting vB) at every block.

Replace-by-fee (``rbf_allowed``): implements BIP-125's rule 3 (the
replacement pays an absolute fee of at least the sum paid by the originals)
and rule 4 (the extra fee pays for the replacement's own size at the
incremental relay fee rate), and requires a strictly higher fee rate than
every original, a simplified stand-in for Bitcoin Core's current rule 6
("the feerate diagram of the mempool must be strictly improved", from
doc/policy/mempool-replacements.md). Left out: BIP-125 rule 1 (signalling,
no longer required by Core), rule 2 (no new unconfirmed inputs) and rule 5
(limit on replaced transactions or clusters). A simplification, not Core's
policy.

Learning code and simulations only.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np

from cipherlab.btc.timing import TARGET_SPACING

from .blocks import Tx

BLOCK_VBYTES = 1_000_000
CAPACITY_VBPS = BLOCK_VBYTES / TARGET_SPACING  # 1,666.67 vB per second


def rbf_allowed(originals: list[Tx], replacement: Tx, incremental_feerate: float = 1.0) -> tuple[bool, str]:
    """Simplified BIP-125 check. ``incremental_feerate`` is in sat/vB (BIP-125's example uses 1)."""
    total = sum(t.fee for t in originals)
    if replacement.fee < total:
        return False, "rule 3: absolute fee below the originals' total"
    if replacement.fee - total < incremental_feerate * replacement.vsize:
        return False, "rule 4: extra fee does not pay for the replacement's own size"
    if replacement.feerate <= max(t.feerate for t in originals):
        return False, "fee rate not higher than every original (simplified rule 6)"
    return True, "ok"


@dataclass
class Mempool:
    """Transactions keyed by id, with the outpoints each one spends. Conflicts go through ``rbf_allowed``."""

    incremental_feerate: float = 1.0
    txs: dict[str, Tx] = field(default_factory=dict)
    spends: dict[str, frozenset] = field(default_factory=dict)

    def add(self, tx: Tx, spends: set) -> tuple[bool, str]:
        spends = frozenset(spends)
        conflicts = [i for i, s in self.spends.items() if s & spends]
        if conflicts:
            ok, why = rbf_allowed([self.txs[i] for i in conflicts], tx, self.incremental_feerate)
            if not ok:
                return False, why
            for i in conflicts:
                del self.txs[i], self.spends[i]
        self.txs[tx.id] = tx
        self.spends[tx.id] = spends
        return True, "replaced" if conflicts else "added"


@dataclass
class SimResult:
    arrival: np.ndarray
    size: np.ndarray
    feerate: np.ndarray
    bucket: np.ndarray
    wait: np.ndarray  # seconds; NaN if never mined
    block_times: np.ndarray
    backlog: np.ndarray  # waiting vB just after each block
    mined_vbytes: np.ndarray  # vB in each block


def simulate(rng: np.random.Generator, duration_s: float, tx_rate: float, size_range=(150, 450),
             feerate_sampler=None, bucket_edges=(1, 2, 5, 10, 20, 50, 100),
             block_vbytes: int = BLOCK_VBYTES, mean_block_s: float = TARGET_SPACING) -> SimResult:
    """Run the fee auction for ``duration_s`` seconds with ``tx_rate`` transactions per second.

    ``feerate_sampler(rng, n)`` returns n fee rates in sat/vB (default: lognormal,
    median 10). Buckets are ``np.digitize(feerate, bucket_edges)``; higher is better.
    """
    n = rng.poisson(tx_rate * duration_s)
    arrival = np.sort(rng.uniform(0, duration_s, n))
    size = rng.integers(size_range[0], size_range[1] + 1, n)
    if feerate_sampler is None:
        feerate = np.exp(rng.normal(np.log(10), 1.0, n))
    else:
        feerate = feerate_sampler(rng, n)
    bucket = np.digitize(feerate, bucket_edges)
    gaps = rng.exponential(mean_block_s, int(duration_s / mean_block_s * 1.5) + 100)
    block_times = np.cumsum(gaps)
    block_times = block_times[block_times <= duration_s]
    wait = np.full(n, np.nan)
    nb = len(bucket_edges) + 1
    idx = [np.flatnonzero(bucket == b) for b in range(nb)]
    times = [arrival[i] for i in idx]
    cums = [np.cumsum(size[i]) for i in idx]
    ptr = [0] * nb
    cum_all = np.cumsum(size)
    mined_total = 0
    backlog = np.empty(len(block_times))
    mined_vb = np.empty(len(block_times))
    for k, t in enumerate(block_times):
        room = block_vbytes
        for b in range(nb - 1, -1, -1):
            avail = int(np.searchsorted(times[b], t, "right"))
            p = ptr[b]
            if avail <= p:
                continue
            base = cums[b][p - 1] if p else 0
            j = min(int(np.searchsorted(cums[b], base + room, "right")), avail)
            if j > p:
                sel = idx[b][p:j]
                wait[sel] = t - arrival[sel]
                used = int(cums[b][j - 1] - base)
                room -= used
                ptr[b] = j
            if j < avail:  # the next transaction in priority order does not fit: block is done
                break
        mined_vb[k] = block_vbytes - room
        mined_total += block_vbytes - room
        arrived = int(np.searchsorted(arrival, t, "right"))
        backlog[k] = (cum_all[arrived - 1] if arrived else 0) - mined_total
    return SimResult(arrival, size, feerate, bucket, wait, block_times, backlog, mined_vb)
