import itertools
import random
from fractions import Fraction

import pytest

from cipherlab.lattice.lll import is_lll_reduced, lll, lll_int


def norm2(v):
    return sum(x * x for x in v)


def det(M):
    """Exact determinant by Fraction Gaussian elimination."""
    A = [[Fraction(x) for x in row] for row in M]
    n, sign, out = len(A), 1, Fraction(1)
    for c in range(n):
        p = next((r for r in range(c, n) if A[r][c] != 0), None)
        if p is None:
            return Fraction(0)
        if p != c:
            A[c], A[p] = A[p], A[c]
            sign = -sign
        out *= A[c][c]
        for r in range(c + 1, n):
            f = A[r][c] / A[c][c]
            A[r] = [x - f * y for x, y in zip(A[r], A[c])]
    return sign * out


def transform(inp, out):
    """T with out = T * inp, solved exactly (inp square and invertible)."""
    n = len(inp)
    # Solve x * inp = out_row for each output row: transpose system.
    T = []
    for row in out:
        A = [[Fraction(inp[j][i]) for j in range(n)] + [Fraction(row[i])] for i in range(n)]
        for c in range(n):
            p = next(r for r in range(c, n) if A[r][c] != 0)
            A[c], A[p] = A[p], A[c]
            A[c] = [x / A[c][c] for x in A[c]]
            for r in range(n):
                if r != c and A[r][c] != 0:
                    f = A[r][c]
                    A[r] = [x - f * y for x, y in zip(A[r], A[c])]
        T.append([A[i][n] for i in range(n)])
    return T


def shortest_by_enumeration(B, box=6):
    best = None
    for coeffs in itertools.product(range(-box, box + 1), repeat=len(B)):
        if any(coeffs):
            v = [sum(c * b[i] for c, b in zip(coeffs, B)) for i in range(len(B[0]))]
            best = norm2(v) if best is None else min(best, norm2(v))
    return best


def test_identity_already_reduced():
    assert lll([[1, 0], [0, 1]]) == [[1, 0], [0, 1]]
    assert is_lll_reduced([[1, 0], [0, 1]])


def test_textbook_example_recomputed():
    B = [[1, 1, 1], [-1, 0, 2], [3, 5, 6]]
    R = lll(B)
    assert is_lll_reduced(R)
    assert abs(det(R)) == abs(det(B)) == 3  # same covolume
    T = transform(B, R)
    assert all(x.denominator == 1 for row in T for x in row) and abs(det(T)) == 1  # unimodular
    assert norm2(R[0]) == shortest_by_enumeration(B) == 1  # recomputed, not remembered
    assert sorted(norm2(v) for v in R) == [1, 2, 5]


def test_same_lattice_and_shorter():
    rng = random.Random(1)
    for _ in range(20):
        n = rng.randint(2, 5)
        while True:
            B = [[rng.randint(-50, 50) for _ in range(n)] for _ in range(n)]
            if det(B) != 0:
                break
        R = lll(B)
        T = transform(B, R)
        assert all(x.denominator == 1 for row in T for x in row) and abs(det(T)) == 1
        assert is_lll_reduced(R)
        lam1 = min(shortest_by_enumeration(R, box=3), shortest_by_enumeration(B, box=3))
        # The provable LLL bound with delta = 3/4: |b_1|^2 <= 2^(n-1) lambda_1^2.
        assert norm2(R[0]) <= 2 ** (n - 1) * lam1


def test_first_vector_can_exceed_shortest_input_vector():
    """LLL does not promise that its output beats the best input vector; seed 1 gives a counterexample."""
    rng = random.Random(1)
    found = False
    for _ in range(20):
        n = rng.randint(2, 5)
        while True:
            B = [[rng.randint(-50, 50) for _ in range(n)] for _ in range(n)]
            if det(B) != 0:
                break
        R = lll(B)
        if norm2(R[0]) > min(norm2(v) for v in B):
            found = True
            assert (norm2(R[0]), min(norm2(v) for v in B)) == (1845, 1673)
    assert found


def test_shortest_vector_matches_brute_force_low_dimension():
    rng = random.Random(2)
    for _ in range(30):
        n = rng.choice([2, 3])
        while True:
            B = [[rng.randint(-30, 30) for _ in range(n)] for _ in range(n)]
            if det(B) != 0:
                break
        R = lll(B, delta=Fraction(99, 100))
        # Enumerate small combinations of the reduced basis (same lattice, nearly orthogonal, so a
        # small box is enough) and of the input basis.
        lam1 = min(shortest_by_enumeration(R, box=4), shortest_by_enumeration(B, box=8))
        assert norm2(R[0]) == lam1


def test_integer_version_matches_fraction_version():
    rng = random.Random(3)
    for _ in range(15):
        n = rng.randint(2, 12)
        B = [[rng.randrange(-2**40, 2**40) for _ in range(n)] for _ in range(n)]
        if det(B) == 0:
            continue
        assert lll_int(B) == lll(B)


def test_dependent_vectors_rejected():
    with pytest.raises(ValueError):
        lll([[1, 2], [2, 4]])
    with pytest.raises(ValueError):
        lll_int([[1, 2], [2, 4]])
