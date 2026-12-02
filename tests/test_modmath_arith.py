import math
import random

import pytest

from cipherlab.modmath.arith import crt, egcd, modinv, modpow

N_CASES = 5_000


def random_cases(seed: int):
    rng = random.Random(seed)
    for _ in range(N_CASES):
        bits = rng.choice([8, 16, 32, 64, 128, 256, 512, 1024, 2048])
        yield rng, bits


def test_egcd_against_math_gcd():
    for rng, bits in random_cases(1):
        a = rng.getrandbits(bits) * rng.choice([1, -1])
        b = rng.getrandbits(bits) * rng.choice([1, -1])
        g, x, y = egcd(a, b)
        assert g == math.gcd(a, b)
        assert a * x + b * y == g


def test_modinv_against_pow():
    checked = 0
    for rng, bits in random_cases(2):
        m = rng.getrandbits(bits) | 1
        if m < 2:
            continue
        a = rng.getrandbits(bits) * rng.choice([1, -1])
        if math.gcd(a, m) == 1:
            assert modinv(a, m) == pow(a, -1, m)
            checked += 1
        else:
            with pytest.raises(ValueError):
                modinv(a, m)
    assert checked > 4_000


@pytest.mark.slow
def test_modpow_against_pow():
    for rng, bits in random_cases(3):
        m = rng.getrandbits(bits) + 1
        b = rng.getrandbits(bits)
        e = rng.getrandbits(bits)
        assert modpow(b, e, m) == pow(b, e, m)


def test_modpow_counts():
    e = 0b1011001  # 7 bits, weight 4
    r, sq, mul = modpow(3, e, 1009, count=True)
    assert r == pow(3, e, 1009)
    assert (sq, mul) == (6, 3)


def test_edge_cases():
    assert modpow(5, 0, 7) == 1
    assert modpow(5, 3, 1) == 0 and pow(5, 3, 1) == 0
    assert modpow(0, 0, 7) == pow(0, 0, 7) == 1
    assert modpow(3, -1, 7) == pow(3, -1, 7)
    assert modinv(3, 1) == pow(3, -1, 1) == 0
    assert modinv(-3, 7) == pow(-3, -1, 7) == 2
    assert modinv(10, 7) == 5
    with pytest.raises(ValueError):
        modinv(6, 9)  # gcd 3
    with pytest.raises(ValueError):
        modinv(0, 7)
    with pytest.raises(ValueError):
        modpow(2, 3, 0)
    assert egcd(0, 0) == (0, 1, 0)


def test_crt():
    rng = random.Random(4)
    for _ in range(500):
        moduli = [3, 5, 7, 11, 13]
        rng.shuffle(moduli)
        x = rng.randrange(math.prod(moduli))
        assert crt([x % m for m in moduli], moduli) == x
    assert crt([2, 3, 2], [3, 5, 7]) == 23  # the classic Sunzi example
    with pytest.raises(ValueError):
        crt([1, 2], [4, 6])


def test_sqrt_mod_against_brute_force():
    from cipherlab.modmath.arith import sqrt_mod
    from cipherlab.modmath.primes import sieve

    for p in [3, 5, 7, 13, 17, 41, 97, 193, 257, 641, 7681, 12289]:  # includes p = 1 mod 2^k cases
        squares = {x * x % p for x in range(p)}
        for c in range(p):
            if c in squares:
                r = sqrt_mod(c, p)
                assert r * r % p == c
            else:
                with pytest.raises(ValueError):
                    sqrt_mod(c, p)
    rng = random.Random(9)
    big = 2**256 - 2**32 - 977
    for p in [p for p in sieve(5000) if p > 2][-50:] + [big, 2**127 - 1, 18446744069414584321]:
        for _ in range(20):
            x = rng.randrange(p)
            r = sqrt_mod(x * x % p, p)
            assert r in (x, (p - x) % p)
