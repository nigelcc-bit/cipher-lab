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
