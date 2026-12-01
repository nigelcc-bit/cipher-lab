"""Textbook RSA, deliberately unpadded.

Key generation: pick primes p != q, n = p*q, phi = (p-1)(q-1), public
exponent e with gcd(e, phi) = 1, private d = e^-1 mod phi.
Encrypt c = m^e mod n; decrypt m = c^d mod n; sign s = m^d; verify s^e == m.

Textbook RSA is NOT secure: it is deterministic and malleable, and with a
small e and small m the ciphertext can be undone with an ordinary cube root.
Real RSA pads messages (OAEP for encryption, PSS for signatures). The lesson
tests in tests/test_modmath_rsa.py show each failure.

Learning code only. Never use it for real keys.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from .arith import modinv, modpow
from .primes import RandomBits, random_prime


@dataclass(frozen=True)
class RSAKey:
    n: int
    e: int
    d: int
    p: int
    q: int

    @property
    def public(self) -> tuple[int, int]:
        return self.n, self.e


def from_primes(p: int, q: int, e: int = 65537) -> RSAKey:
    """Build a key from two distinct primes. Raises ValueError if gcd(e, phi) != 1."""
    if p == q:
        raise ValueError("p and q must differ")
    phi = (p - 1) * (q - 1)
    if math.gcd(e, phi) != 1:
        raise ValueError("e is not coprime to phi")
    return RSAKey(n=p * q, e=e, d=modinv(e, phi), p=p, q=q)


def generate(bits: int, e: int = 65537, rng: RandomBits | None = None) -> RSAKey:
    """Toy key with a ``bits``-bit modulus, from two random primes of about bits/2 bits.

    Rejects p == q, primes with gcd(e, p - 1) != 1 or gcd(e, q - 1) != 1, and
    pairs whose product is not exactly ``bits`` bits.
    """
    if bits < 8:
        raise ValueError("bits must be >= 8")
    while True:
        p, _ = random_prime(bits // 2, rng)
        q, _ = random_prime(bits - bits // 2, rng)
        if p == q or (p * q).bit_length() != bits:
            continue
        if math.gcd(e, (p - 1) * (q - 1)) != 1:
            continue
        return from_primes(p, q, e)


def _check_range(x: int, n: int) -> None:
    if not 0 <= x < n:
        raise ValueError("value must be in [0, n)")


def encrypt(public: tuple[int, int], m: int) -> int:
    n, e = public
    _check_range(m, n)
    return modpow(m, e, n)


def decrypt(key: RSAKey, c: int) -> int:
    _check_range(c, key.n)
    return modpow(c, key.d, key.n)


def decrypt_crt(key: RSAKey, c: int) -> int:
    """Decrypt with the CRT speed-up: two half-size exponentiations, then recombine (Garner)."""
    _check_range(c, key.n)
    p, q = key.p, key.q
    dp, dq = key.d % (p - 1), key.d % (q - 1)
    q_inv = modinv(q, p)
    mp = modpow(c % p, dp, p)
    mq = modpow(c % q, dq, q)
    h = q_inv * (mp - mq) % p
    return mq + h * q


def sign(key: RSAKey, m: int) -> int:
    _check_range(m, key.n)
    return modpow(m, key.d, key.n)


def verify(public: tuple[int, int], m: int, s: int) -> bool:
    n, e = public
    if not (0 <= m < n and 0 <= s < n):
        return False
    return modpow(s, e, n) == m
