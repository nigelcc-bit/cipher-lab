import math
import random

import pytest

from cipherlab.modmath.primes import (
    FIXED_BASES,
    is_probable_prime,
    miller_rabin_round,
    random_prime,
    sieve,
    strong_liars,
)

CARMICHAEL = [561, 1105, 1729, 2465, 2821, 6601, 8911]


def fermat_test(n: int, a: int) -> bool:
    """Fermat test: a^(n-1) == 1 (mod n). Carmichael numbers pass for every coprime a."""
    return pow(a, n - 1, n) == 1


def test_sieve_small():
    assert sieve(1) == [] and sieve(2) == [2]
    assert sieve(30) == [2, 3, 5, 7, 11, 13, 17, 19, 23, 29]
    assert len(sieve(10**6)) == 78_498  # pi(10^6)
    assert all(all(p % d for d in range(2, math.isqrt(p) + 1)) for p in sieve(2000))


def test_matches_sieve_below_one_million():
    is_p = bytearray(10**6)
    for p in sieve(10**6 - 1):
        is_p[p] = 1
    for n in range(10**6):
        assert is_probable_prime(n) == bool(is_p[n]), n


def test_2047_strong_pseudoprime_base_2():
    assert 2047 == 23 * 89
    assert miller_rabin_round(2047, 2)
    assert is_probable_prime(2047, bases=[2])
    assert not is_probable_prime(2047)


def test_3215031751_fools_bases_2_to_7():
    n = 3215031751
    assert n == 151 * 751 * 28351
    assert all(miller_rabin_round(n, a) for a in (2, 3, 5, 7))
    assert not miller_rabin_round(n, 11)
    assert not is_probable_prime(n)


def test_carmichael_fool_fermat_not_miller_rabin():
    for n in CARMICHAEL:
        coprime = [a for a in range(2, n - 1) if math.gcd(a, n) == 1]
        assert all(fermat_test(n, a) for a in coprime), n  # Fermat is fooled every time
        assert not is_probable_prime(n), n
        # Miller-Rabin rounds alone (no trial division) catch it with a small base.
        assert not all(miller_rabin_round(n, a) for a in FIXED_BASES if a % n), n


def test_fixed_bases_can_be_fooled():
    """Probabilistic, fixed bases: this 79-bit composite passes all 12 default bases."""
    n = 318665857834031151167461
    p, q = 399165290221, 798330580441
    assert p * q == n and is_probable_prime(p) and is_probable_prime(q)
    assert is_probable_prime(n)  # fooled
    assert not miller_rabin_round(n, 41)  # one more base exposes it


def test_known_primes_and_composites():
    assert is_probable_prime(2**61 - 1)
    assert is_probable_prime(2**127 - 1)
    assert 2**67 - 1 == 193707721 * 761838257287
    assert not is_probable_prime(2**67 - 1)
    assert is_probable_prime(2**256 - 2**32 - 977)  # secp256k1 field prime (Lab 3)


def test_random_rounds():
    rng = random.Random(5)
    assert is_probable_prime(2**127 - 1, rounds=20, rng=rng)
    assert not is_probable_prime(3215031751, rounds=20, rng=rng)
    assert is_probable_prime(2**89 - 1, rounds=5)  # default: secrets


def test_strong_liars():
    liars = strong_liars(2047)
    assert 2 in liars and 1 in liars and 2046 in liars
    assert all(miller_rabin_round(2047, a) for a in liars)
    assert len(liars) <= (2047 - 1) // 4
    assert strong_liars(9) == [1, 8]
    with pytest.raises(ValueError):
        strong_liars(13)
    with pytest.raises(ValueError):
        strong_liars(10)


@pytest.mark.parametrize("bits", [2, 8, 64, 256])
def test_random_prime(bits):
    rng = random.Random(bits)
    for _ in range(5):
        p, tried = random_prime(bits, rng)
        assert p.bit_length() == bits and tried >= 1
        assert is_probable_prime(p, rounds=10, rng=rng)
    p, _ = random_prime(64)  # default: secrets
    assert p.bit_length() == 64
