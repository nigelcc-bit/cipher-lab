import math
import random

import pytest

from cipherlab.modmath.dlog import dlog_brute, dlog_bsgs
from cipherlab.modmath.factor import fermat, pollard_rho, trial_division
from cipherlab.modmath.primes import is_probable_prime, random_prime

SEMIPRIMES = [(1009, 1013), (65521, 65537), (104723, 104729), (2147483647, 2305843009213693951)]


@pytest.mark.parametrize("p,q", SEMIPRIMES[:3])
def test_trial_division(p, q):
    f, work = trial_division(p * q)
    assert f == min(p, q) and (p * q) % f == 0
    assert work == 1 + (f - 1) // 2  # one try for 2, then 3, 5, ..., f
    assert trial_division(97) == (97, 5)  # prime: tries 2, 3, 5, 7, 9
    assert trial_division(1024, count=False) == 2


@pytest.mark.parametrize("p,q", SEMIPRIMES)
def test_pollard_rho(p, q):
    rng = random.Random(p)
    f, work = pollard_rho(p * q, rng)
    assert f in (p, q) and work > 0
    with pytest.raises(ValueError):
        pollard_rho(2147483647, rng)


def test_fermat_close_and_far():
    f, it = fermat(104723 * 104729)
    assert f in (104723, 104729) and it == 1
    f, it = fermat(3 * 1000003, max_iter=10)
    assert f is None and it == 10
    assert fermat(3 * 1000003, max_iter=10**6)[0] == 3


def test_factor_random_semiprimes_product():
    rng = random.Random(7)
    for bits in (12, 16, 20):
        p, _ = random_prime(bits, rng)
        q, _ = random_prime(bits, rng)
        if p == q:
            continue
        n = p * q
        f, _ = pollard_rho(n, rng)
        assert f * (n // f) == n and f in (p, q)
        f, _ = trial_division(n)
        assert f == min(p, q)


def safe_prime(bits: int, rng: random.Random) -> int:
    while True:
        q, _ = random_prime(bits - 1, rng)
        if is_probable_prime(2 * q + 1):
            return 2 * q + 1


@pytest.mark.parametrize("bits", [12, 16, 20])
def test_dlog_random_cases(bits):
    rng = random.Random(bits)
    p = safe_prime(bits, rng)
    q = (p - 1) // 2
    g = 4  # a square, so it generates the subgroup of prime order q
    for _ in range(10):
        x = rng.randrange(q)
        h = pow(g, x, p)
        xb, work_b = dlog_brute(g, h, p, order=q)
        xs, work_s, mem = dlog_bsgs(g, h, p, order=q)
        assert pow(g, xb, p) == h and pow(g, xs, p) == h
        assert xb == xs == x
        assert work_b == x
        assert mem <= q**0.5 + 1


def test_dlog_full_group_and_errors():
    p, g = 23, 5  # 5 generates the full group of order 22
    for x in range(22):
        h = pow(g, x, p)
        assert dlog_brute(g, h, p, count=False) == x
        assert dlog_bsgs(g, h, p, count=False) == x
    with pytest.raises(ValueError):
        dlog_brute(4, 5, 23, order=11)  # 5 is not a square mod 23
    with pytest.raises(ValueError):
        dlog_bsgs(4, 5, 23, order=11)


def test_pollard_rho_max_work():
    rng = random.Random(3)
    n = 2147483647 * 2305843009213693951
    f, work = pollard_rho(n, rng, max_work=30)
    assert f is None and 30 <= work <= 33
    f, work = pollard_rho(n, rng, max_work=10**7)
    assert f == 2147483647


def test_factorize():
    from cipherlab.modmath.factor import factorize

    rng = random.Random(4)
    for n in [1, 2, 97, 2**10 * 3**5 * 65537, 2**67 - 1, 104723 * 104729 * 3 * 3, 2147483647 * 2305843009213693951]:
        f, rest = factorize(n, rng)
        assert rest == [] and math.prod(p**e for p, e in f.items()) == n
        assert all(is_probable_prime(p) for p in f)
    assert factorize(2**67 - 1, rng)[0] == {193707721: 1, 761838257287: 1}
    f, rest = factorize(2147483647 * 2305843009213693951 * 3, rng, trial_bound=10, rho_max_work=30)
    assert f == {3: 1} and rest == [2147483647 * 2305843009213693951]
