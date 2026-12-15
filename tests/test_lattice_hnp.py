"""HNP recovery tests. Toy keys only: every key and signature is generated here with a fixed seed."""

import random

import numpy as np
import pytest

from cipherlab.ec.curve import SECP256K1, jacobian_scalar_mult
from cipherlab.ec.ecdsa import verify
from cipherlab.ec.toycurves import make_prime_order_curve
from cipherlab.lattice.hnp import check_with_signature, recover
from cipherlab.lattice.oracle import biased_nonce, biased_signatures, clean_signatures
from cipherlab.modmath.arith import modinv


@pytest.fixture(scope="module")
def toy64():
    return make_prime_order_curve(64, random.Random(64))


def test_oracle_nonces_have_the_stated_bias():
    rng = random.Random(1)
    n = SECP256K1.n
    B = n >> 4
    assert all(1 <= biased_nonce(n, 4, rng, "msb-zero") < B for _ in range(200))
    assert all(biased_nonce(n, 4, rng, "lsb-zero") % 16 == 0 for _ in range(200))
    assert all(3 * B <= biased_nonce(n, 4, rng, "small-range", window=3) < 4 * B for _ in range(200))


def test_biased_signatures_verify(toy64):
    rng = random.Random(2)
    d = rng.randrange(1, toy64.n)
    Q = jacobian_scalar_mult(d, toy64.generator)
    for sg in biased_signatures(d, 5, 4, rng, curve=toy64):
        assert verify(Q, sg.h, (sg.r, sg.s))


@pytest.mark.parametrize("variant,mode", [("msb", "msb-zero"), ("lsb", "lsb-zero"), ("fixed-window", "small-range")])
def test_variants_recover(toy64, variant, mode):
    rng = random.Random(3)
    for _ in range(3):
        d = rng.randrange(1, toy64.n)
        sigs = biased_signatures(d, 31, 4, rng, mode, curve=toy64, window=9)
        assert recover(sigs, toy64.n, 4, variant, curve=toy64, window=9) == d


def test_held_out_check_rejects_wrong_key(toy64):
    rng = random.Random(4)
    d = rng.randrange(1, toy64.n)
    sg = biased_signatures(d, 1, 4, rng, curve=toy64)[0]
    assert check_with_signature(d, sg, toy64)
    assert not check_with_signature((d + 1) % toy64.n, sg, toy64)


def test_lesson_a_few_bits_is_enough(toy64):
    """Stopped by RFC 6979 (Lab 3): deterministic, unbiased nonces leak no bits to stack up."""
    rng = random.Random(5)
    for _ in range(3):
        d = rng.randrange(1, toy64.n)
        sigs = biased_signatures(d, 31, 4, rng, "msb-zero", curve=toy64)  # 4 leaked bits, 30 in the lattice
        assert recover(sigs, toy64.n, 4, curve=toy64) == d


def test_lesson_rfc6979_resists(toy64):
    """Stopped by RFC 6979 itself: the same attack on Lab 3's clean signer finds nothing."""
    rng = random.Random(6)
    for leak in (4, 8):
        d = rng.randrange(1, toy64.n)
        assert recover(clean_signatures(d, 31, curve=toy64), toy64.n, leak, curve=toy64) is None


def test_lesson_one_bit_known_answer():
    """Stopped by RFC 6979 (unbiased nonces): even one leaked bit per signature pins the key down.

    On a 16-bit toy curve a brute force over every key finds the single key consistent with
    "every nonce is below n/2"; each lattice answer that passes the held-out check agrees with it.
    """
    rng = random.Random(7)
    curve = make_prime_order_curve(16, rng)
    n = curve.n
    d = rng.randrange(1, n)
    sigs = biased_signatures(d, 40, 1, rng, "msb-zero", curve=curve)
    t = np.array([s.r * modinv(s.s, n) % n for s in sigs], dtype=np.int64)
    u = np.array([s.h * modinv(s.s, n) % n for s in sigs], dtype=np.int64)
    cand = np.arange(1, n, dtype=np.int64)
    ok = np.ones(len(cand), dtype=bool)
    for ti, ui in zip(t, u):
        ok &= ((ti * cand + ui) % n) < (n >> 1)
    assert list(cand[ok]) == [d]  # brute force: exactly one key fits
    answers = []
    for i in range(10):  # independent batches of one-bit signatures for the same key
        batch = biased_signatures(d, 60, 1, rng, "msb-zero", curve=curve, start=100 * (i + 1))
        answers.append(recover(batch, n, 1, curve=curve))
    found = [a for a in answers if a is not None]
    assert found and all(a == d for a in found)


@pytest.mark.slow
def test_secp256k1_eight_bit_leak():
    """Full-size check on secp256k1 (toy key, generated here): 8 leaked bits, 40 signatures in the lattice."""
    rng = random.Random(8)
    d = rng.randrange(1, SECP256K1.n)
    sigs = biased_signatures(d, 41, 8, rng, "msb-zero")
    assert recover(sigs, SECP256K1.n, 8) == d
