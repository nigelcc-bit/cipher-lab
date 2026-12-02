"""Cost and size model for Lab 3 (elliptic curves), from labs/03-elliptic-curves/experiments.py.

Learning code only. Every function states its valid range; the key-size
function is a heuristic model, not a security recommendation.
"""

from __future__ import annotations

import math
from functools import lru_cache

from .curve import SECP256K1


def scalar_mult_ops(bits: int) -> float:
    """Expected doublings plus additions for double-and-add with a random ``bits``-bit scalar.

    1.5 * (bits - 1): bits - 1 doublings and about (bits - 1) / 2 additions,
    the same shape as square-and-multiply in Lab 2. Experiment 1 checked this
    on random 256-bit scalars (see the lab README). Valid for any bits >= 1;
    measured only at 256 bits.
    """
    return 1.5 * (bits - 1)


def ecdlp_generic_work(order_bits: float) -> float:
    """About 2^(order_bits / 2) group operations: the cost of a generic attack
    (baby-step giant-step or Pollard rho) on a discrete log in a group of that
    order. For secp256k1 (256-bit order) that is about 2^128, i.e. 128-bit
    classical security. Model only: Lab 4 will measure the generic attack on
    small curves. Ignores constant factors (rho needs about sqrt(pi n / 4)).
    """
    return 2.0 ** (order_bits / 2)


def _length_probs(m: int) -> dict[int, float]:
    """Distribution of the DER INTEGER content length of v uniform in [1, m).

    A positive integer of bit length b needs b // 8 + 1 content bytes (a
    leading 0x00 is added when the top bit of the top byte is set).
    """
    probs: dict[int, float] = {}
    total = m - 1
    b = 1
    while (1 << (b - 1)) < m:
        lo, hi = 1 << (b - 1), min(1 << b, m)
        probs[b // 8 + 1] = probs.get(b // 8 + 1, 0.0) + (hi - lo) / total
        b += 1
    return probs


@lru_cache(maxsize=None)
def _der_dist(n: int) -> tuple[tuple[int, float], ...]:
    pr = _length_probs(n)  # r = x(R) mod n, modelled as uniform on [1, n)
    ps = _length_probs(n // 2 + 1)  # low-S: s uniform on [1, n/2]
    out: dict[int, float] = {}
    for lr, a in pr.items():
        for ls, b in ps.items():
            out[6 + lr + ls] = out.get(6 + lr + ls, 0.0) + a * b
    return tuple(sorted(out.items()))


def der_length_distribution(n: int = SECP256K1.n, *, sighash_byte: bool = False) -> dict[int, float]:
    """Predicted distribution of DER-encoded low-S ECDSA signature lengths in bytes.

    DER is 0x30 len 0x02 len(r) r 0x02 len(s) s, so length = 6 + len(r) + len(s).
    With r uniform on [1, n) and s uniform on [1, n/2], for secp256k1 this
    gives about 49.8% at 71 bytes, 49.8% at 70 and 0.39% at 69 (mean 70.494).
    Bitcoin appends a 1-byte sighash type, shifting every length up by one
    (``sighash_byte=True``): about half 72 and half 71, mean 71.494, which is
    the average BIP-62 states. Experiment 3 compared this with 20,000
    signatures. A BIP-340 Schnorr signature is always 64 bytes.
    Valid for 256-bit orders; other sizes are untested.
    """
    shift = 1 if sighash_byte else 0
    return {length + shift: p for length, p in _der_dist(n)}


def nfs_log2_work(modulus_bits: float) -> float:
    """log2 of the number field sieve heuristic L_n[1/3, (64/9)^(1/3)] without its o(1) term:
    exp((64/9)^(1/3) * (ln n)^(1/3) * (ln ln n)^(2/3)). Heuristic model only."""
    ln_n = modulus_bits * math.log(2)
    c = (64 / 9) ** (1 / 3)
    return c * ln_n ** (1 / 3) * math.log(ln_n) ** (2 / 3) / math.log(2)


def equal_security_rsa_bits(security_bits: float) -> float:
    """RSA modulus size (bits) at which the NFS heuristic reaches 2^security_bits work.

    HEURISTIC: the o(1) term is dropped and constant factors are ignored, so
    this is a model output, not a recommendation. It gives about 2,538 bits for
    128-bit security, below the widely used 3072-bit equivalence (see the lab
    README). Valid range: security_bits from 64 to 256 (modulus sizes from
    about 513 to 13,547 bits under this heuristic).
    """
    if not 64 <= security_bits <= 256:
        raise ValueError("security_bits must be in [64, 256]")
    lo, hi = 64.0, 60_000.0
    for _ in range(200):
        mid = (lo + hi) / 2
        if nfs_log2_work(mid) < security_bits:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def pohlig_hellman_work_model(n_factored: dict[int, int]) -> float:
    """Model of Pohlig-Hellman's cost: sum over q^e || n of e * sqrt(q) BSGS-sized steps.

    For a prime order this is sqrt(n), the same as a generic attack, which is
    why a prime group order defeats Pohlig-Hellman. Experiment 5 in
    labs/04-small-curves checks that measured work grows as sqrt(largest q).
    """
    return float(sum(e * math.sqrt(q) for q, e in n_factored.items()))


# ---------- Lab 4: measured generic ECDLP costs ----------
# From labs/04-small-curves/out/results.json (seed 20261203), prime-order j=0 toy
# curves with 16- to 40-bit orders, 60 trials per size.
RHO_COLLISION_CONSTANT = 1.2435  # mean rho length / sqrt(n); ideal random walk: sqrt(pi/2) = 1.2533
NEGATION_SPEEDUP = 1.335  # plain rho work / negation-map rho work (95% CI 1.221 to 1.463)
RHO_VALID_BITS = (16, 40)


def ecdlp_rho_work(order_bits: float, negation: bool = False) -> float:
    """Expected Pollard rho group operations for a group of ``order_bits``-bit prime order.

    RHO_COLLISION_CONSTANT * 2^(order_bits / 2): the measured number of walk
    steps before the first repeated point (the birthday quantity that
    parallel collision search also pays), 1.2435 sqrt(n) on toy curves against
    sqrt(pi/2) = 1.2533 for an ideal random walk. With ``negation=True``,
    divide by the measured negation-map speedup 1.335 (ideal sqrt(2)).
    Brent's cycle detection, as run in Lab 4, spends about 1.97 sqrt(n) instead;
    distinguished-point methods avoid most of that overhead.

    Valid range checked: 16- to 40-bit orders. Anything larger, including
    secp256k1's 256 bits, is an extrapolation (model output, not measured).
    """
    work = RHO_COLLISION_CONSTANT * 2.0 ** (order_bits / 2)
    return work / NEGATION_SPEEDUP if negation else work


def ecdlp_glv_factor() -> float:
    """sqrt(3): the extra factor an efficiently computable order-3 endomorphism could give rho.

    PRIOR ONLY, NOT MEASURED. secp256k1 has the endomorphism
    lambda * (x, y) = (beta * x, y) with lambda and beta primitive cube roots of
    unity (libsecp256k1, src/scalar_impl.h; checked in tests). Together with
    negation, each point has an orbit of up to 6 equivalent points, so a walk on
    orbits would need about sqrt(6) fewer steps in total; the extra factor
    over negation alone is sqrt(3). Lab 4 does not implement or measure this.
    """
    return math.sqrt(3)


def secp256k1_rho_extrapolation(ops_per_second: float = 1e12) -> dict:
    """MODEL OUTPUT, NOT MEASURED: rho cost for secp256k1's 256-bit order.

    ``ops_per_second`` is an ASSUMED rate of group operations per second
    (illustrative default 1e12), not a benchmark of any real hardware.
    Returns log2 of the expected group operations (plain, with the negation
    map, and with negation plus the prior-only GLV factor) and years at the
    assumed rate for the negation-map figure.
    """
    plain = ecdlp_rho_work(256)
    neg = ecdlp_rho_work(256, negation=True)
    glv = neg / ecdlp_glv_factor()
    year = 365.25 * 24 * 3600
    return {
        "log2_ops_plain": math.log2(plain),
        "log2_ops_negation": math.log2(neg),
        "log2_ops_negation_glv_prior": math.log2(glv),
        "assumed_ops_per_second": ops_per_second,
        "years_negation": neg / ops_per_second / year,
    }
