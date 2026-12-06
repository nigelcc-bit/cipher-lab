import numpy as np

from cipherlab.pq.lwe import Q, decrypt, encrypt, failure_probability, keygen, solve_mod


def test_round_trip_small_noise():
    rng = np.random.default_rng(1)
    s, A, b = keygen(rng, B=2)
    for _ in range(2000):
        bit = int(rng.integers(0, 2))
        u, v = encrypt(A, b, bit, rng)
        assert decrypt(s, u, v) == bit
    assert failure_probability(2) < 1e-12  # possible in principle (sum up to 128 > q/4) but vanishingly rare


def test_failure_probability_grows_with_noise():
    p = [failure_probability(B) for B in (2, 4, 8, 16)]
    assert p == sorted(p) and p[-1] > 0.1
    assert 0 <= p[0] < 1e-12


def test_lesson_noise_is_the_security():
    """Stopped by the noise: with errors, Gaussian elimination recovers the wrong secret (that is LWE)."""
    rng = np.random.default_rng(2)
    s, A, _ = keygen(rng, B=0)
    b_exact = (A @ s) % Q
    assert (solve_mod(A, b_exact) == s).all()  # zero noise: the secret falls out every time
    for _ in range(10):
        s, A, b = keygen(rng, B=4)
        assert not (solve_mod(A, b) == s).all()  # with noise: a wrong secret
