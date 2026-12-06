"""Toy Regev-style LWE encryption of single bits ("linear algebra with noise").

Parameters (insecure, for learning): secret dimension n = 16, modulus q = 257
(prime), m = 64 public samples, noise e_i uniform on [-B, B].

- Key: secret s in Z_q^n; public (A, b = A s + e mod q) with A uniform m x n.
- Encrypt a bit: pick each sample with probability 1/2 (a random subset S);
  u = sum_{i in S} a_i, v = sum_{i in S} b_i + bit * floor(q/2).
- Decrypt: x = v - <u, s> = sum_{i in S} e_i + bit * floor(q/2) (mod q);
  answer 1 if x is nearer q/2 than 0 (q/4 <= x < 3q/4), else 0. It fails when
  the summed noise drifts past q/4.

Without noise, (A, b) is an exact linear system and Gaussian elimination mod q
recovers s; the errors are the security ("learning with errors").

This is NOT ML-DSA. ML-DSA (FIPS 204) is built on Module-LWE with rejection
sampling ("Fiat-Shamir with aborts", Lab 7); this module only shows the
underlying hard problem in its simplest form.

Learning code only.
"""

from __future__ import annotations

import numpy as np

from cipherlab.modmath.arith import modinv

N_DIM, Q, M_SAMPLES = 16, 257, 64


def keygen(rng: np.random.Generator, B: int, n: int = N_DIM, q: int = Q, m: int = M_SAMPLES):
    """Return (s, A, b) with b = A s + e mod q, e uniform on [-B, B]."""
    s = rng.integers(0, q, n)
    A = rng.integers(0, q, (m, n))
    e = rng.integers(-B, B + 1, m)
    return s, A, (A @ s + e) % q


def encrypt(A: np.ndarray, b: np.ndarray, bit: int, rng: np.random.Generator, q: int = Q):
    mask = rng.integers(0, 2, len(b))
    return (mask @ A) % q, (int(mask @ b) + bit * (q // 2)) % q


def decrypt(s: np.ndarray, u: np.ndarray, v: int, q: int = Q) -> int:
    x = (v - int(u @ s)) % q
    return int(4 * x >= q and 4 * x < 3 * q)


def failure_probability(B: int, m: int = M_SAMPLES, q: int = Q) -> float:
    """Exact decryption-failure probability (averaged over keys, subsets and a uniform bit).

    The summed noise is a sum over k ~ Binomial(m, 1/2) samples of uniform{-B..B}
    noise: build its distribution by repeated convolution, wrap it mod q, and
    add the probability that it decodes to the wrong bit for bit = 0 and bit = 1.
    """
    from math import comb

    unit = np.full(2 * B + 1, 1.0 / (2 * B + 1))
    dist = np.array([1.0])  # k = 0: zero noise
    total = np.zeros(2 * m * B + 1)  # support [-mB, mB]
    for k in range(m + 1):
        w = comb(m, k) / 2**m
        off = m * B - k * B
        total[off : off + len(dist)] += w * dist
        dist = np.convolve(dist, unit)
    xs = np.arange(-m * B, m * B + 1)
    fail = 0.0
    for bit in (0, 1):
        x = (xs + bit * (q // 2)) % q
        decoded = ((4 * x >= q) & (4 * x < 3 * q)).astype(int)
        fail += 0.5 * float(total[decoded != bit].sum())
    return fail


def solve_mod(A: np.ndarray, b: np.ndarray, q: int = Q) -> np.ndarray:
    """Solve A s = b (mod prime q) for s by Gaussian elimination, using the first rows that
    give full rank (modmath.modinv for pivots)."""
    A = [list(map(int, row)) for row in A]
    b = list(map(int, b))
    n = len(A[0])
    rows = [r + [bb] for r, bb in zip(A, b)]
    piv_rows = []
    for col in range(n):
        p = next((i for i in range(len(rows)) if i not in piv_rows and rows[i][col] % q), None)
        if p is None:
            raise ValueError("rank deficient")
        inv = modinv(rows[p][col], q)
        rows[p] = [x * inv % q for x in rows[p]]
        for i in range(len(rows)):
            if i != p and rows[i][col] % q:
                f = rows[i][col]
                rows[i] = [(x - f * y) % q for x, y in zip(rows[i], rows[p])]
        piv_rows.append(p)
    return np.array([rows[piv_rows[col]][n] for col in range(n)])
