"""Small closed-form models for Lab 7, each checked in labs/07-zero-knowledge/experiments.py.

Learning code only.
"""

from __future__ import annotations

import math


def cheat_success(c_bits: int, rounds: int = 1) -> float:
    """Chance a prover without the secret passes ``rounds`` Schnorr identification rounds
    with a 2^c_bits challenge space: 2^(-c_bits * rounds). Experiment 1 checked
    c_bits = 1, 4, 8 and repeated rounds."""
    return 2.0 ** (-c_bits * rounds)


def fuzz_pass_probability(f: float, N: int) -> float:
    """Chance a circuit wrong on a fraction f of inputs passes N independent random tests: (1 - f)^N.
    Experiment 4 simulated f = 1%, 5%, 10% for N up to 300."""
    return (1.0 - f) ** N


def log2_fuzz_pass_probability(f: float, N: int) -> float:
    """log2((1 - f)^N), exact even when the probability underflows."""
    return N * math.log2(1.0 - f)


def tests_needed(f: float, security_bits: float) -> int:
    """Smallest N with (1 - f)^N <= 2^-security_bits: ceil(security_bits / -log2(1 - f)).
    For f = 0.01 and 128 bits this is 8,828 (computed, experiment 4)."""
    return math.ceil(security_bits / -math.log2(1.0 - f))


def reserves_detection(p: float, m: int) -> float:
    """Chance at least one of m omitted customers checks their inclusion proof,
    each independently with probability p: 1 - (1 - p)^m. Experiment 5 simulated it."""
    return 1.0 - (1.0 - p) ** m
