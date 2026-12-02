"""Lab 2: number theory, the maths under public-key cryptography.

Submodules: ``arith`` (egcd, modinv, modpow, icbrt, crt), ``primes``
(sieve, Miller-Rabin, random primes), ``dh`` (toy Diffie-Hellman, RFC 3526
group 14), ``rsa`` (textbook RSA, unpadded), ``factor`` and ``dlog`` (toy
attacks) and ``costs`` (fitted cost model; generic attacks only, never a
measure of real key strength).

Learning code only. Not constant-time. Never use it for real keys.
"""

from . import arith, costs, dh, dlog, factor, primes, rsa
from .arith import crt, egcd, icbrt, modinv, modpow, sqrt_mod
from .primes import is_probable_prime, random_prime, sieve

__all__ = [
    "arith", "costs", "dh", "dlog", "factor", "primes", "rsa",
    "crt", "egcd", "icbrt", "modinv", "modpow", "sqrt_mod", "is_probable_prime", "random_prime", "sieve",
]
