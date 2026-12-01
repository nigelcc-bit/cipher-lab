import random

from cipherlab.modmath.dh import G, RFC3526_GROUP14_P, dh_public, dh_shared
from cipherlab.modmath.primes import is_probable_prime


def test_textbook_example():
    p, g, a, b = 23, 5, 6, 15
    A, B = dh_public(g, a, p), dh_public(g, b, p)
    assert (A, B) == (8, 19)
    assert dh_shared(B, a, p) == dh_shared(A, b, p) == 2


def test_rfc3526_group14_typo_guard_safe_prime():
    p = RFC3526_GROUP14_P
    assert p.bit_length() == 2048
    assert is_probable_prime(p)
    assert is_probable_prime((p - 1) // 2)  # safe prime
    assert G == 2


def _pi_times_2_to(k: int) -> int:
    """floor(pi * 2^k) with Machin's formula in integer arithmetic (64 guard bits)."""
    guard = 64
    one = 1 << (k + guard)

    def arctan_inv(x: int) -> int:
        total = term = one // x
        n, sign = 1, -1
        while term:
            term //= x * x
            total += sign * (term // (2 * n + 1))
            sign, n = -sign, n + 1
        return total

    return (4 * (4 * arctan_inv(5) - arctan_inv(239))) >> guard


def test_rfc3526_group14_matches_defining_formula():
    # RFC 3526 section 3: p = 2^2048 - 2^1984 - 1 + 2^64 * { [2^1918 pi] + 124476 }
    p = 2**2048 - 2**1984 - 1 + 2**64 * (_pi_times_2_to(1918) + 124476)
    assert p == RFC3526_GROUP14_P


def test_group14_round_trip():
    rng = random.Random(14)
    p = RFC3526_GROUP14_P
    for _ in range(3):
        a, b = rng.randrange(2, p - 1), rng.randrange(2, p - 1)
        A, B = dh_public(G, a, p), dh_public(G, b, p)
        assert dh_shared(B, a, p) == dh_shared(A, b, p) == pow(G, a * b, p)
