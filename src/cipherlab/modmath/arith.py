"""Modular arithmetic: extended gcd, inverses, fast exponentiation, CRT.

Learning code only. Python's built-in big integers; nothing here is
constant-time, so timing would leak secret exponents. Checked against
``math.gcd``, ``pow(a, -1, m)`` and ``pow(b, e, m)`` in
``tests/test_modmath_arith.py``.
"""

from __future__ import annotations

import math
from collections.abc import Sequence


def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Extended Euclid: return ``(g, x, y)`` with ``a*x + b*y == g == gcd(a, b) >= 0``.

    Iterative form. Invariants: ``a*x0 + b*y0 == r0`` and ``a*x1 + b*y1 == r1``.
    """
    r0, r1 = a, b
    x0, x1 = 1, 0
    y0, y1 = 0, 1
    while r1 != 0:
        q = r0 // r1
        r0, r1 = r1, r0 - q * r1
        x0, x1 = x1, x0 - q * x1
        y0, y1 = y1, y0 - q * y1
    if r0 < 0:  # make the gcd non-negative
        r0, x0, y0 = -r0, -x0, -y0
    return r0, x0, y0


def modinv(a: int, m: int) -> int:
    """Inverse of ``a`` modulo ``m``, in ``[0, m)``. Raises ValueError if gcd(a, m) != 1."""
    if m < 1:
        raise ValueError("modulus must be positive")
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError(f"{a} has no inverse modulo {m} (gcd = {g})")
    return x % m


def modpow(base: int, exp: int, mod: int, *, count: bool = False):
    """``base**exp % mod`` by left-to-right square-and-multiply.

    Start from the top bit of ``exp``. For each lower bit: square the
    accumulator, then multiply by ``base`` if the bit is 1. An L-bit exponent
    with Hamming weight w costs L-1 squarings and w-1 multiplications.

    With ``count=True`` return ``(result, squarings, multiplications)``.
    A negative ``exp`` uses the modular inverse of ``base``.
    """
    if mod < 1:
        raise ValueError("modulus must be positive")
    if exp < 0:
        base, exp = modinv(base, mod), -exp
    squarings = multiplications = 0
    if mod == 1:
        result = 0
    elif exp == 0:
        result = 1
    else:
        base %= mod
        result = base  # the top bit is always 1
        for bit in bin(exp)[3:]:  # remaining bits, most significant first
            result = result * result % mod
            squarings += 1
            if bit == "1":
                result = result * base % mod
                multiplications += 1
    if count:
        return result, squarings, multiplications
    return result


def icbrt(n: int) -> int:
    """Exact integer cube root: the largest x with x**3 <= n (n >= 0). Newton's method, no floats.

    Start above the root (2^ceil(bits/3)) and iterate x <- (2x + n // x^2) // 3,
    which decreases monotonically to floor(cbrt(n)).
    """
    if n < 0:
        raise ValueError("n must be non-negative")
    if n < 2:
        return n
    x = 1 << -(-n.bit_length() // 3)
    while True:
        y = (2 * x + n // (x * x)) // 3
        if y >= x:
            return x
        x = y


def sqrt_mod(c: int, p: int) -> int:
    """A square root of c modulo an odd prime p (Tonelli-Shanks). Raises ValueError if none exists.

    Write p - 1 = q * 2^s with q odd and pick a non-residue z. Start from
    x = c^((q+1)/2), t = c^q and repeatedly fix the 2-power part of t using
    powers of z^q until t = 1; then x^2 = c. For p = 3 mod 4 this reduces to
    x = c^((p+1)/4).
    """
    c %= p
    if c == 0:
        return 0
    if p == 2:
        return c
    if pow(c, (p - 1) // 2, p) != 1:
        raise ValueError(f"{c} is not a square modulo {p}")
    q, s = p - 1, 0
    while q % 2 == 0:
        q //= 2
        s += 1
    if s == 1:
        return pow(c, (p + 1) // 4, p)
    z = 2
    while pow(z, (p - 1) // 2, p) != p - 1:
        z += 1
    m, cz, t, x = s, pow(z, q, p), pow(c, q, p), pow(c, (q + 1) // 2, p)
    while t != 1:
        i, t2 = 0, t
        while t2 != 1:
            t2 = t2 * t2 % p
            i += 1
        b = pow(cz, 1 << (m - i - 1), p)
        m, cz = i, b * b % p
        t, x = t * cz % p, x * b % p
    return x


def crt(residues: Sequence[int], moduli: Sequence[int]) -> int:
    """Chinese remainder theorem: the unique ``x`` in ``[0, prod(moduli))`` with
    ``x % m_i == r_i % m_i`` for every i. Moduli must be positive and pairwise coprime."""
    if len(residues) != len(moduli) or not moduli:
        raise ValueError("need the same, non-zero number of residues and moduli")
    if any(m < 1 for m in moduli):
        raise ValueError("moduli must be positive")
    for i in range(len(moduli)):
        for j in range(i + 1, len(moduli)):
            if math.gcd(moduli[i], moduli[j]) != 1:
                raise ValueError(f"moduli {moduli[i]} and {moduli[j]} are not coprime")
    big_m = math.prod(moduli)
    x = 0
    for r, m in zip(residues, moduli):
        mi = big_m // m
        x += r * mi * modinv(mi, m)
    return x % big_m
