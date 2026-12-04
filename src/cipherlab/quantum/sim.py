"""Tiny statevector simulations of Shor's period finding and Grover's search, in plain NumPy.

A statevector for q qubits has 2^q complex amplitudes, so the cost doubles
with every qubit: this is for tiny inputs only (N = 15, N = 21, a 10-qubit
Grover search), to check the textbook predictions, not a quantum computer.

Learning code only.
"""

from __future__ import annotations

import math
from fractions import Fraction

import numpy as np

# ---------- Shor: order finding ----------


def modexp_permutation(a: int, N: int, t: int, m: int) -> np.ndarray:
    """The controlled modular-exponentiation oracle as a permutation of basis states.

    Basis state |x>|y> (x: t counting qubits, y: m work qubits) maps to
    |x>|a^x * y mod N> for y < N, and is left alone for y >= N. That is a
    permutation matrix; it is stored as the index array ``perm`` with
    new_state[perm[i]] = old_state[i] (a dense 2^(t+m) square matrix would
    be needlessly large).
    """
    if math.gcd(a, N) != 1 or N > 2**m:
        raise ValueError("need gcd(a, N) = 1 and N <= 2^m")
    M, W = 2**t, 2**m
    perm = np.empty(M * W, dtype=np.int64)
    for x in range(M):
        ax = pow(a, x, N)
        for y in range(W):
            y2 = (ax * y) % N if y < N else y
            perm[x * W + y] = x * W + y2
    return perm


def inverse_qft_matrix(t: int) -> np.ndarray:
    """The inverse QFT on t qubits: F^dagger[k, x] = exp(-2 pi i x k / 2^t) / sqrt(2^t)."""
    M = 2**t
    k = np.arange(M)
    return np.exp(-2j * np.pi * np.outer(k, k) / M) / math.sqrt(M)


def order_finding_state(a: int, N: int, t: int, m: int) -> np.ndarray:
    """Final statevector (shape 2^t x 2^m) of the order-finding circuit.

    1. Counting register in uniform superposition (Hadamards), work register |1>.
    2. Apply the modular-exponentiation oracle (permutation).
    3. Apply the inverse QFT to the counting register.
    """
    M, W = 2**t, 2**m
    state = np.zeros(M * W, dtype=complex)
    state[np.arange(M) * W + 1] = 1 / math.sqrt(M)
    perm = modexp_permutation(a, N, t, m)
    new = np.zeros_like(state)
    new[perm] = state
    psi = new.reshape(M, W)
    return inverse_qft_matrix(t) @ psi


def counting_distribution(state: np.ndarray) -> np.ndarray:
    """Probability of each counting-register outcome (the work register traced out)."""
    return (np.abs(state) ** 2).sum(axis=1)


def order_from_measurement(y: int, t: int, a: int, N: int) -> int | None:
    """Continued fractions: the best fraction s/r to y / 2^t with r < N; return r if a^r = 1 (mod N)."""
    if y == 0:
        return None
    r = Fraction(y, 2**t).limit_denominator(N - 1).denominator
    return r if pow(a, r, N) == 1 else None


def factors_from_order(a: int, r: int, N: int) -> tuple[int, int] | None:
    """gcd(a^(r/2) - 1, N) and gcd(a^(r/2) + 1, N), if r is even and they are non-trivial."""
    if r % 2:
        return None
    h = pow(a, r // 2, N)
    f1, f2 = math.gcd(h - 1, N), math.gcd(h + 1, N)
    if 1 < f1 < N and 1 < f2 < N:
        return f1, f2
    return None


def shor_success_probability(a: int, N: int, t: int, m: int) -> float:
    """Exact probability (from the statevector) that one run yields the true order."""
    p = counting_distribution(order_finding_state(a, N, t, m))
    return float(sum(p[y] for y in range(2**t) if order_from_measurement(y, t, a, N) is not None))


# ---------- Grover ----------


def grover_state(n_qubits: int, marked: int, iterations: int) -> np.ndarray:
    """Statevector after ``iterations`` Grover steps from the uniform superposition.

    Each step: the oracle flips the sign of the marked item, then the
    diffusion operator 2|s><s| - I reflects about the uniform state |s>.
    """
    N = 2**n_qubits
    psi = np.full(N, 1 / math.sqrt(N))
    for _ in range(iterations):
        psi[marked] = -psi[marked]
        psi = 2 * psi.mean() - psi
    return psi


def grover_success_formula(N: int, k: int) -> float:
    """sin^2((2k + 1) asin(1/sqrt(N))) for one marked item after k iterations."""
    return math.sin((2 * k + 1) * math.asin(1 / math.sqrt(N))) ** 2


def grover_optimal_iterations(N: int) -> int:
    """floor(pi/4 * sqrt(N))."""
    return math.floor(math.pi / 4 * math.sqrt(N))
