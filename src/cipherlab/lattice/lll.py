"""LLL lattice reduction in pure Python with exact arithmetic.

Lenstra-Lenstra-Lovasz (1982). Input: linearly independent integer row
vectors b_0 .. b_{n-1}. Output: a basis of the same lattice whose vectors are
short and nearly orthogonal. Two conditions, with Gram-Schmidt vectors b*_i
and coefficients mu_ij = <b_i, b*_j> / <b*_j, b*_j>:

- size-reduced: |mu_ij| <= 1/2 for j < i;
- Lovasz: |b*_k|^2 >= (delta - mu_{k,k-1}^2) |b*_{k-1}|^2 (delta = 3/4 by default).

Two implementations of the same algorithm:

- ``lll`` keeps the Gram-Schmidt data as ``fractions.Fraction`` and updates it
  incrementally on each size reduction and swap (Cohen, "A Course in
  Computational Algebraic Number Theory", Algorithm 2.6.3). Exact; slow.
- ``lll_int`` is the all-integer version (Cohen's Algorithm 2.6.7, after de
  Weger): it stores d_i = prod |b*_j|^2 (j < i) and lambda_ij = d_{j+1} mu_ij,
  which are integers, so no fractions are needed. Exact; several times faster.
  The tests check the two return the same basis.

Learning code only. Toy keys only: nothing here touches a real key or chain data.
"""

from __future__ import annotations

import math
from fractions import Fraction


def _dot(u, v):
    return sum(a * b for a, b in zip(u, v))


def gram_schmidt(basis):
    """Gram-Schmidt vectors b*_i (as Fractions) and the mu matrix."""
    bstar, mu = [], [[Fraction(0)] * len(basis) for _ in basis]
    for i, b in enumerate(basis):
        v = [Fraction(x) for x in b]
        for j in range(i):
            mu[i][j] = Fraction(_dot(b, bstar[j])) / _dot(bstar[j], bstar[j])
            v = [a - mu[i][j] * c for a, c in zip(v, bstar[j])]
        bstar.append(v)
    return bstar, mu


def is_lll_reduced(basis, delta=Fraction(3, 4)) -> bool:
    bstar, mu = gram_schmidt(basis)
    norms = [_dot(v, v) for v in bstar]
    if any(abs(mu[i][j]) > Fraction(1, 2) for i in range(len(basis)) for j in range(i)):
        return False
    return all(norms[k] >= (delta - mu[k][k - 1] ** 2) * norms[k - 1] for k in range(1, len(basis)))


def _size_reduce(b, mu, k, j):
    q = math.floor(mu[k][j] + Fraction(1, 2))  # nearest integer, ties up (as in lll_int)
    if q:
        b[k] = [x - q * y for x, y in zip(b[k], b[j])]
        mu[k][j] -= q
        for i in range(j):
            mu[k][i] -= q * mu[j][i]


def lll(basis, delta=Fraction(3, 4)):
    """LLL-reduce ``basis`` (list of integer rows) with exact Fraction arithmetic."""
    b = [[int(x) for x in row] for row in basis]
    n = len(b)
    if n < 2:
        return b
    delta = Fraction(delta)
    bstar, mu = gram_schmidt(b)
    B = [_dot(v, v) for v in bstar]
    if any(x == 0 for x in B):
        raise ValueError("basis vectors must be linearly independent")
    k = 1
    while k < n:
        _size_reduce(b, mu, k, k - 1)
        if B[k] < (delta - mu[k][k - 1] ** 2) * B[k - 1]:
            m = mu[k][k - 1]
            Bk = B[k] + m * m * B[k - 1]
            mu[k][k - 1] = m * B[k - 1] / Bk
            B[k] = B[k - 1] * B[k] / Bk
            B[k - 1] = Bk
            b[k], b[k - 1] = b[k - 1], b[k]
            for j in range(k - 1):
                mu[k][j], mu[k - 1][j] = mu[k - 1][j], mu[k][j]
            for i in range(k + 1, n):
                t = mu[i][k]
                mu[i][k] = mu[i][k - 1] - m * t
                mu[i][k - 1] = t + mu[k][k - 1] * mu[i][k]
            k = max(1, k - 1)
        else:
            for j in range(k - 2, -1, -1):
                _size_reduce(b, mu, k, j)
            k += 1
    return b


def lll_int(basis, delta=Fraction(3, 4)):
    """The same reduction with integer arithmetic only (Cohen Algorithm 2.6.7)."""
    b = [[int(x) for x in row] for row in basis]
    n = len(b)
    if n < 2:
        return b
    delta = Fraction(delta)
    dn, dd = delta.numerator, delta.denominator
    d = [1] * (n + 1)  # d[0] = 1, d[i+1] = d_i in Cohen's 1-based notation
    lam = [[0] * n for _ in range(n)]
    # incremental Gram-Schmidt (integral version)
    for i in range(n):
        for j in range(i + 1):
            u = _dot(b[i], b[j])
            for t in range(j):
                u = (d[t + 1] * u - lam[i][t] * lam[j][t]) // d[t]
            if j < i:
                lam[i][j] = u
            else:
                if u == 0:
                    raise ValueError("basis vectors must be linearly independent")
                d[i + 1] = u

    def red(k, l):
        if 2 * abs(lam[k][l]) > d[l + 1]:
            q = (2 * lam[k][l] + d[l + 1]) // (2 * d[l + 1])
            b[k] = [x - q * y for x, y in zip(b[k], b[l])]
            lam[k][l] -= q * d[l + 1]
            for i in range(l):
                lam[k][i] -= q * lam[l][i]

    k = 1
    while k < n:
        red(k, k - 1)
        # Lovasz in integers: dd * d_{k+1} d_{k-1} < (dn d_k^2 - dd lam^2)
        if dd * d[k + 1] * d[k - 1] < dn * d[k] * d[k] - dd * lam[k][k - 1] ** 2:
            b[k], b[k - 1] = b[k - 1], b[k]
            for j in range(k - 1):
                lam[k][j], lam[k - 1][j] = lam[k - 1][j], lam[k][j]
            lm = lam[k][k - 1]
            Bv = (d[k - 1] * d[k + 1] + lm * lm) // d[k]
            for i in range(k + 1, n):
                t = lam[i][k]
                lam[i][k] = (d[k + 1] * lam[i][k - 1] - lm * t) // d[k]
                lam[i][k - 1] = (Bv * t + lm * lam[i][k]) // d[k + 1]
            d[k] = Bv
            k = max(1, k - 1)
        else:
            for j in range(k - 2, -1, -1):
                red(k, j)
            k += 1
    return b
