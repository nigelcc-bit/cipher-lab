import math
import random

import pytest

from cipherlab.modmath import rsa
from cipherlab.modmath.arith import icbrt
from cipherlab.modmath.factor import fermat
from cipherlab.modmath.primes import is_probable_prime, random_prime


def test_textbook_example():
    key = rsa.from_primes(61, 53, e=17)
    assert key.n == 3233 and key.d == 2753
    assert rsa.encrypt(key.public, 65) == 2790
    assert rsa.decrypt(key, 2790) == 65
    assert rsa.decrypt_crt(key, 2790) == 65


def test_generate():
    rng = random.Random(21)
    key = rsa.generate(256, rng=rng)
    assert key.n.bit_length() == 256 and key.p != key.q
    assert is_probable_prime(key.p) and is_probable_prime(key.q)
    assert key.e * key.d % ((key.p - 1) * (key.q - 1)) == 1
    with pytest.raises(ValueError):
        rsa.from_primes(7, 11, e=3)  # gcd(3, 60) = 3
    with pytest.raises(ValueError):
        rsa.from_primes(61, 61)


def test_decrypt_crt_matches_decrypt():
    rng = random.Random(22)
    key = rsa.generate(512, rng=rng)
    for _ in range(500):
        c = rng.randrange(key.n)
        assert rsa.decrypt_crt(key, c) == rsa.decrypt(key, c) == pow(c, key.d, key.n)


def test_round_trip_and_range():
    rng = random.Random(23)
    key = rsa.generate(256, rng=rng)
    for _ in range(50):
        m = rng.randrange(key.n)
        assert rsa.decrypt(key, rsa.encrypt(key.public, m)) == m
    with pytest.raises(ValueError):
        rsa.encrypt(key.public, key.n)


def test_sign_verify():
    rng = random.Random(24)
    key = rsa.generate(256, rng=rng)
    m = rng.randrange(key.n)
    s = rsa.sign(key, m)
    assert rsa.verify(key.public, m, s)
    assert not rsa.verify(key.public, (m + 1) % key.n, s)
    assert not rsa.verify(key.public, m, (s + 1) % key.n)
    assert not rsa.verify(key.public, m, key.n + s)


def test_icbrt():
    rng = random.Random(25)
    for _ in range(2000):
        x = rng.getrandbits(rng.choice([1, 8, 64, 300, 1000]))
        for n in (x**3, x**3 + 1, max(x**3 - 1, 0)):
            r = icbrt(n)
            assert r**3 <= n < (r + 1) ** 3
    assert [icbrt(n) for n in range(10)] == [0, 1, 1, 1, 1, 1, 1, 1, 2, 2]


# ---- lessons ------------------------------------------------------------------------------

def test_lesson_malleability():
    """Stopped by padding: OAEP for encryption, PSS for signatures."""
    rng = random.Random(31)
    key = rsa.generate(512, rng=rng)
    m1, m2 = rng.randrange(2, 2**200), rng.randrange(2, 2**200)
    c1, c2 = rsa.encrypt(key.public, m1), rsa.encrypt(key.public, m2)
    forged = c1 * c2 % key.n  # made without the private key
    assert rsa.decrypt(key, forged) == m1 * m2 % key.n


def test_lesson_small_exponent_cube_root():
    """Stopped by padding (OAEP), which makes m large and random so m**3 wraps past n."""
    rng = random.Random(32)
    key = rsa.generate(1024, e=3, rng=rng)
    m = int.from_bytes(b"meet at the usual place at nine", "big")  # 247 bits; m**3 < n
    assert m**3 < key.n
    c = rsa.encrypt(key.public, m)
    assert c == m**3  # no reduction mod n happened
    assert icbrt(c) == m  # recovered with no key at all


def test_lesson_shared_prime_factor():
    """Stopped by drawing every prime from a well-seeded random generator so no two keys share one."""
    rng = random.Random(33)
    shared, _ = random_prime(256, rng)
    a, _ = random_prime(256, rng)
    b, _ = random_prime(256, rng)
    n1, n2 = shared * a, shared * b
    p = math.gcd(n1, n2)  # one gcd breaks both keys
    assert p == shared
    assert {p, n1 // p} == {shared, a} and {p, n2 // p} == {shared, b}


def test_lesson_close_primes_fermat():
    """Stopped by choosing p and q independently at random, so |p - q| is astronomically large."""
    rng = random.Random(34)
    p, _ = random_prime(512, rng)
    q = p + 2
    while not is_probable_prime(q):
        q += 2
    n = p * q
    f, iterations = fermat(n, max_iter=10)
    assert f in (p, q) and iterations <= 3
