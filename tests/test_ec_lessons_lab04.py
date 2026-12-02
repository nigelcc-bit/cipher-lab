import math
import random

from cipherlab.ec import ecdlp
from cipherlab.ec.costs import pohlig_hellman_work_model
from cipherlab.ec.curve import jacobian_scalar_mult
from cipherlab.ec.toycurves import make_prime_order_curve, make_smooth_order_curve


def test_lesson_prime_order_matters():
    """Stopped by a prime group order (secp256k1's n is prime), so Pohlig-Hellman gains nothing."""
    rng = random.Random(41)
    smooth, f = make_smooth_order_curve(64, 1 << 16, rng)
    assert smooth.n.bit_length() >= 60 and max(f) <= 1 << 16
    d = rng.randrange(smooth.n)
    Q = jacobian_scalar_mult(d, smooth.generator)
    got, work, _ = ecdlp.pohlig_hellman(smooth.generator, Q, f)
    assert got == d
    assert work < 2**16  # thousands of operations, not 2^32
    # A prime-order curve of the same size: Pohlig-Hellman is one BSGS on the whole order.
    prime = make_prime_order_curve(64, rng)
    assert pohlig_hellman_work_model({prime.n: 1}) >= 2**31.5  # about sqrt(n): no faster than rho
    assert pohlig_hellman_work_model(f) < 2**16
    # Run it for real on a smaller prime-order curve: same work as BSGS on n.
    small = make_prime_order_curve(28, rng)
    d = rng.randrange(small.n)
    Q = jacobian_scalar_mult(d, small.generator)
    got, ph_work, _ = ecdlp.pohlig_hellman(small.generator, Q, {small.n: 1})
    assert got == d and ph_work > math.isqrt(small.n)


def test_lesson_invalid_curve_attack():
    """Stopped by point validation (Lab 3, lesson 4): reject any point not on the curve before using it."""
    rng = random.Random(42)
    curve = make_prime_order_curve(48, rng)
    d = rng.randrange(1, curve.n)

    def victim(P):  # computes d * P without checking that P is on the curve
        return ecdlp.scalar_mult_unchecked(d, P, curve)

    leak = ecdlp.invalid_curve_leak(curve, victim, rng, max_q=1 << 20)
    assert leak["queries"] >= 1 and leak["bits_leaked"] > 0
    assert d % leak["modulus"] == leak["d_mod_M"]
    assert leak["modulus"] > curve.n and leak["d_mod_M"] == d  # the whole key, from a few queries
    for q, r in zip(leak["moduli"], leak["residues"]):
        assert d % q == r


def test_secp256k1_endomorphism():
    """The endomorphism behind GLV: lambda * (x, y) = (beta * x, y), with lambda and beta cube roots of 1.

    lambda is copied from libsecp256k1 (src/scalar_impl.h, secp256k1_const_lambda);
    beta is computed here as a cube root of unity mod p.
    """
    from cipherlab.ec.curve import SECP256K1 as C

    lam = 0x5363AD4CC05C30E0A5261C028812645A122E22EA20816678DF02967C1B23BD72
    assert pow(lam, 3, C.n) == 1 and (lam * lam + lam + 1) % C.n == 0
    roots = {pow(g, (C.p - 1) // 3, C.p) for g in range(2, 20)} - {1}
    assert len(roots) == 2 and all(pow(b, 3, C.p) == 1 for b in roots)
    G = C.generator
    lG = jacobian_scalar_mult(lam, G)
    betas = [b for b in roots if lG.x == b * G.x % C.p and lG.y == G.y]
    assert len(betas) == 1
    beta = betas[0]
    rng = random.Random(43)
    for _ in range(5):  # holds for every point, not just G
        P = jacobian_scalar_mult(rng.randrange(1, C.n), G)
        lP = jacobian_scalar_mult(lam, P)
        assert (lP.x, lP.y) == (beta * P.x % C.p, P.y)


def test_invalid_curve_finish_with_public_key():
    rng = random.Random(44)
    curve = make_prime_order_curve(48, rng)
    d = rng.randrange(1, curve.n)
    Q = jacobian_scalar_mult(d, curve.generator)
    leak = ecdlp.invalid_curve_leak(curve, lambda P: ecdlp.scalar_mult_unchecked(d, P, curve), rng,
                                    max_q=1 << 12, public_key=Q)  # small q bound: forces a partial leak
    assert leak["d"] == d
    if leak["modulus"] < curve.n:
        assert leak["finish_work"] > 0
