"""Reusable estimates for biased-nonce lattice attacks (checked in labs/10-hnp-lattice/experiments.py).

Context: Breitner and Heninger, "Biased Nonce Sense: Lattice Attacks against
Weak ECDSA Signatures in Cryptocurrencies", IACR ePrint 2019/023. No figures
from the paper are used here; every number below comes from this lab's own
toy-key experiments.

Learning code only; toy keys only.
"""

from __future__ import annotations

import math

# log2(2 pi e / 12) / 2: the per-coordinate cost of the Gaussian heuristic against a target
# whose entries are uniform on [-B/2, B/2] (centred) instead of the lattice's typical vector.
GH_CENTRED = math.log2(2 * math.pi * math.e / 12) / 2  # about 0.2547 bits
GH_UNCENTRED = GH_CENTRED + 1  # entries uniform on [0, B): twice as long, one bit worse


def hnp_min_signatures(leak_bits: int, margin: float = 1.3, order_bits: int = 256) -> int:
    """Rule of thumb: about order_bits / leak_bits signatures, times a margin (experiments 1 and 2)."""
    return math.ceil(margin * order_bits / leak_bits)


def gh_min_signatures(leak_bits: int, order_bits: float = 256, centred: bool = True) -> int | None:
    """Smallest number of signatures (in the lattice, plus one held out) for which the hidden key's
    vector is shorter than the Gaussian-heuristic shortest vector of this lab's lattice:

        m (L - c) > log2(n) + 1.25,   c = 0.2547 centred, 1.2547 uncentred.

    A heuristic, not a theorem; LLL needs more than this (experiment 1). Returns None when
    L <= c: then no number of signatures puts the key's vector below the heuristic.
    """
    c = GH_CENTRED if centred else GH_UNCENTRED
    if leak_bits <= c:
        return None
    m = math.floor((order_bits + 1 + GH_CENTRED) / (leak_bits - c)) + 1
    return m + 1


def gap_bits(leak_bits: int, m: int, order_bits: float = 256, centred: bool = True) -> float:
    """log2 of (Gaussian-heuristic length / hidden vector length) for m lattice signatures.
    Positive means the key's vector should be the shortest; LLL needs a comfortable margin."""
    c = GH_CENTRED if centred else GH_UNCENTRED
    return (m * (leak_bits - c) - order_bits - 1 - GH_CENTRED) / (m + 1)


# Fitted in experiment 3 (integer LLL on secp256k1-size HNP lattices, dimensions 8-28, one run each,
# on the machine that produced labs/10-hnp-lattice/out/results.json). Extrapolated to dimension 41 it
# predicts about 99 s against the 61.0 s measured there, so treat it as a rough upper guide.
LLL_TIME_A = 6.78e-06
LLL_TIME_B = 4.442


def lll_time_estimate(dim: int, a: float | None = None, b: float | None = None) -> float:
    """Seconds for ``lll_int`` on a 256-bit HNP lattice of dimension ``dim``: a * dim^b,
    with a and b fitted in experiment 3 on this machine (pure Python; other machines differ)."""
    a = LLL_TIME_A if a is None else a
    b = LLL_TIME_B if b is None else b
    if a is None or b is None:
        raise ValueError("no fitted constants yet")
    return a * dim**b
