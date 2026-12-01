"""Cost model for the Lab 2 toy algorithms, fitted from labs/02-number-theory/experiments.py.

WARNING: trial division, Pollard rho, brute force and baby-step giant-step are
generic attacks. Real RSA and finite-field Diffie-Hellman are broken by the
number field sieve, which is sub-exponential and far faster at large sizes.
So ``factor_work(2048, "rho")`` hugely overstates the security of RSA-2048,
and this model must not be used to estimate real key strength. Each function
is only checked inside the range stated in its docstring; outside it the
numbers are extrapolations of a toy model.

Learning code only.
"""

from __future__ import annotations

import math

# Fitted lines log2(mean work) = intercept + slope * bits, from out/results.json
# (seed 20261201). Slopes with 95% CIs are in labs/02-number-theory/README.md.
_FACTOR_FITS = {
    "trial": {"intercept": -1.512, "slope": 0.5006, "range": (20, 48)},
    "rho": {"intercept": 0.844, "slope": 0.2522, "range": (20, 64)},
}
_DLOG_FITS = {
    "brute": {"intercept": -2.415, "slope": 1.0005, "range": (16, 28)},
    "bsgs": {"intercept": -0.125, "slope": 0.4976, "range": (16, 40)},
}


def modexp_mults(bits: int) -> float:
    """Expected squarings plus multiplications for square-and-multiply with a random ``bits``-bit exponent.

    1.5 * (bits - 1): bits - 1 squarings, and a multiply for each of the
    (bits - 1) / 2 expected one-bits below the top bit. Experiment 1 measured
    (squarings + multiplications) / bits = 1.4979 (sd 0.0213) over 1,000
    exponents, matching the prediction at every size.
    Valid range checked: 256 to 2048-bit exponents.
    """
    return 1.5 * (bits - 1)


def prime_search_candidates(bits: int) -> float:
    """Expected odd candidates drawn before a random ``bits``-bit prime is found.

    ln(2^bits) / 2, from the prime number theorem (primes have density about
    1/ln N, and only odd numbers are drawn). Experiment 2 measured
    observed/predicted ratios of 0.978 to 0.995, each 95% CI covering the
    prediction. Valid range checked: 256 to 2048 bits.
    """
    return bits * math.log(2) / 2


def _from_fit(fit: dict, bits: float) -> float:
    return 2.0 ** (fit["intercept"] + fit["slope"] * bits)


def factor_work(bits: float, method: str) -> float:
    """Expected work to factor a balanced ``bits``-bit semiprime with a toy method.

    - ``"trial"``: divisions by trial division; fitted slope 0.5006 (predicted
      0.5, work ~ sqrt(n)). Valid range checked: n of 20 to 48 bits.
    - ``"rho"``: f evaluations by Pollard rho (Floyd); fitted slope 0.2522
      (predicted 0.25, work ~ n^(1/4)). Valid range checked: n of 20 to 64 bits.

    From experiment 4. WARNING: generic attacks only; the number field sieve
    breaks real RSA far faster, so this must not be used for real key strength.
    """
    if method not in _FACTOR_FITS:
        raise ValueError(f"method must be one of {sorted(_FACTOR_FITS)}")
    return _from_fit(_FACTOR_FITS[method], bits)


def dlog_work(bits: float, method: str) -> float:
    """Expected group multiplications for a discrete log in a ``bits``-bit safe-prime group
    (subgroup of order (p - 1) / 2).

    - ``"brute"``: fitted slope 1.0005 (predicted 1.0). Valid range checked: 16 to 28 bits.
    - ``"bsgs"``: baby-step giant-step, fitted slope 0.4976 (predicted 0.5); its
      table holds about the same number of entries as the baby steps (memory
      slope 0.4973). Valid range checked: 16 to 40 bits.

    From experiment 5. WARNING: generic attacks only; the number field sieve
    breaks real finite-field Diffie-Hellman far faster, so this must not be
    used for real key strength.
    """
    if method not in _DLOG_FITS:
        raise ValueError(f"method must be one of {sorted(_DLOG_FITS)}")
    return _from_fit(_DLOG_FITS[method], bits)


def valid_range(kind: str, method: str) -> tuple[int, int]:
    """Bit range over which a fitted model was checked, e.g. valid_range("factor", "rho")."""
    fits = {"factor": _FACTOR_FITS, "dlog": _DLOG_FITS}[kind]
    return fits[method]["range"]
