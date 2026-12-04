"""Attack-timing and block-time model, checked in labs/05-bitcoin/experiments.py.

Learning code only.
"""

from __future__ import annotations

import math

from .supply import issued_supply  # noqa: F401  (re-exported: part of the reusable model)

TARGET_SPACING = 600  # seconds (nPowTargetSpacing)
INTERVAL = 2016  # blocks per difficulty period (DifficultyAdjustmentInterval)


def on_spend_success(T: float, mean_block: float, k: int = 1) -> float:
    """Chance an on-spend attacker who needs ``T`` finishes before the victim's transaction confirms.

    Block times are exponential with mean ``mean_block`` (same units as T). If
    the transaction confirms in the next block (k = 1) the attacker wins with
    probability exp(-T / mean). If congestion means it confirms only after k
    blocks, the attacker wins when k blocks take longer than T: the Erlang
    survival sum_{i<k} exp(-T/mean) (T/mean)^i / i!.
    Experiments 1 and 2 checked this by simulation (1,000,000 draws per case).
    Valid for any T >= 0, mean > 0, k >= 1. Ignores fee bidding and propagation.
    """
    if k < 1 or mean_block <= 0 or T < 0:
        raise ValueError("need k >= 1, mean_block > 0, T >= 0")
    lam = T / mean_block
    term, total = math.exp(-lam), 0.0
    for i in range(k):
        total += term
        term *= lam / (i + 1)
    return total


def mean_block_time(r: float = 0.0, interval: int = INTERVAL, spacing: float = TARGET_SPACING) -> float:
    """Long-run mean block time (seconds) under Bitcoin's retarget, with hashrate growing by ``r`` per period.

    Bitcoin Core's GetNextWorkRequired measures the timespan from the first to
    the last block of a period: ``interval - 1`` = 2015 intervals, not 2016.
    The next period's mean interval is then m = (spacing * interval) / G / (1 + r),
    where G is a sum of 2015 exponentials of mean 1 (the measured window in
    units of the old mean). Since E[1/G] = 1/(interval - 2):

        mean_block_time = spacing * interval / ((interval - 2) * (1 + r))
                        = 1,209,600 / (2014 * (1 + r)) = 600.596 / (1 + r) seconds.

    Experiment 3 checked this for r = 0, 2%, 5% and 10%. Valid while the 4x
    clamp does not bind (per-period changes well inside a factor of 4).
    """
    return spacing * interval / ((interval - 2) * (1.0 + r))
