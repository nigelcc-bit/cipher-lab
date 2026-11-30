"""Generic brute-force cost model for an ideal k-bit hash.

These are the costs of generic attacks, which treat the hash as a random
function. They are upper bounds on attack cost only in the sense that a
structural break of the hash could do better; none is known for SHA-256.

Both formulas were checked empirically on truncated SHA-256 in
``labs/01-hashing-commitments/experiments.py`` (results in that lab's README).

Learning code only.
"""

from __future__ import annotations

import math

SECONDS_PER_YEAR = 365.25 * 24 * 3600


def collision_work(bits: float) -> float:
    """Expected hash evaluations to find the first collision in a ``bits``-bit hash.

    Birthday bound: with N = 2^bits equally likely outputs, the expected number
    of draws until two match is about sqrt(pi * N / 2) = sqrt(pi/2) * 2^(bits/2)
    ~ 1.2533 * 2^(bits/2). Experiment 2 (birthday collisions, k = 16..32)
    fitted a slope of log2(mean tries) on k consistent with the predicted 0.5.
    """
    return math.sqrt(math.pi / 2) * 2.0 ** (bits / 2)


def preimage_work(bits: float) -> float:
    """Expected hash evaluations to find any input hashing to a given ``bits``-bit target.

    Each try succeeds with probability 2^-bits, so the number of tries is
    geometric with mean 2^bits. Experiment 3 (preimage, k = 8..20) fitted a
    slope of log2(mean tries) on k consistent with the predicted 1.0.
    """
    return 2.0**bits


def years_at(work: float, hashes_per_second: float) -> float:
    """Wall-clock years to do ``work`` hash evaluations at a given rate."""
    return work / hashes_per_second / SECONDS_PER_YEAR
