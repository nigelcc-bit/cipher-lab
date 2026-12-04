import random

import pytest

from cipherlab.ec.curve import SECP256K1, jacobian_scalar_mult
from cipherlab.ec.ecdlp import bsgs
from cipherlab.ec.schnorr import tagged_hash
from cipherlab.ec.toycurves import make_prime_order_curve
from cipherlab.zk.pedersen import (
    HASH_TAG,
    SECP256K1_PARAMS,
    PedersenParams,
    add,
    commit,
    open_commitment,
    trapdoor_open,
)

N = SECP256K1.n


def test_h_generator():
    H = SECP256K1_PARAMS.H
    assert SECP256K1.contains(H.x, H.y) and H != SECP256K1.generator and H.y % 2 == 0
    x0 = int.from_bytes(tagged_hash(HASH_TAG, b""), "big") % SECP256K1.p
    assert H.x >= x0 and H.x - x0 < 1000  # the first x at or after the hash that lies on the curve


def test_round_trip_and_wrong_openings():
    rng = random.Random(1)
    for _ in range(10):
        m = rng.randrange(N)
        C, r = commit(m, rng=rng)
        assert open_commitment(C, m, r)
        assert not open_commitment(C, (m + 1) % N, r)
        assert not open_commitment(C, m, (r + 1) % N)


def test_homomorphic_sum():
    rng = random.Random(2)
    m1, m2 = rng.randrange(N), rng.randrange(N)
    C1, r1 = commit(m1, rng=rng)
    C2, r2 = commit(m2, rng=rng)
    assert add(C1, C2) == commit((m1 + m2) % N, (r1 + r2) % N)[0]


def test_lesson_trapdoor_opens_to_anything():
    """Stopped by making H by hashing, so nobody knows t = log_G(H)."""
    rng = random.Random(3)
    t = rng.randrange(1, N)
    bad = PedersenParams(SECP256K1, SECP256K1.generator, jacobian_scalar_mult(t, SECP256K1.generator))
    m, m_fake = 100, 1_000_000
    C, r = commit(m, params=bad, rng=rng)
    r_fake = trapdoor_open(m, r, m_fake, t, N)
    assert open_commitment(C, m, r, bad) and open_commitment(C, m_fake, r_fake, bad)


def test_lesson_quantum_flip_side():
    """Pedersen hiding is perfect but binding rests on discrete logs: at full size this is what
    Shor's algorithm would do. Lab 1's hash commitment is the opposite (binding survives quantum).
    Defence for long-lived commitments: hash-based binding, or a post-quantum commitment."""
    rng = random.Random(4)
    toy = make_prime_order_curve(24, rng)
    params = PedersenParams.for_curve(toy)
    # Perfect hiding: for a fixed C, every message has exactly one opening r.
    small = make_prime_order_curve(10, rng)
    sp = PedersenParams.for_curve(small)
    C, _ = commit(5, 7, sp)
    for m in (0, 1, 2, 5, small.n - 1):
        assert sum(open_commitment(C, m, r, sp) for r in range(small.n)) == 1
    # Binding falls once log_G(H) is known; here Lab 4's BSGS plays Shor's role.
    t, _, _ = bsgs(params.G, params.H, toy.n)
    assert jacobian_scalar_mult(t, params.G) == params.H
    C, r = commit(42, params=params, rng=rng)
    r2 = trapdoor_open(42, r, 999, t, toy.n)
    assert open_commitment(C, 42, r, params) and open_commitment(C, 999, r2, params)
