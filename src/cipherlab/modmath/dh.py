"""Toy finite-field Diffie-Hellman.

Alice picks a secret a and publishes A = g^a mod p; Bob picks b and publishes
B = g^b mod p. Both compute the shared secret g^(ab) mod p: Alice as B^a,
Bob as A^b. An eavesdropper sees g, p, A and B and would need a discrete log.

Learning code only: no key validation, no key derivation, no authentication
(so a man in the middle can sit between Alice and Bob), not constant-time.
"""

from __future__ import annotations

from .arith import modpow

# RFC 3526 ("More Modular Exponential (MODP) Diffie-Hellman groups for Internet
# Key Exchange (IKE)"), Section 3, the 2048-bit MODP Group (group 14):
#     p = 2^2048 - 2^1984 - 1 + 2^64 * { [2^1918 pi] + 124476 },  g = 2.
# The hex below was transcribed from that section. The RFC page could not be
# fetched from this session, so tests/test_modmath_dh.py confirms the digits two
# independent ways: by recomputing the formula above with pi computed locally,
# and by checking that p is a 2048-bit safe prime ((p - 1) / 2 is also prime).
RFC3526_GROUP14_P = int(
    "FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1"
    "29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD"
    "EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245"
    "E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED"
    "EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D"
    "C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F"
    "83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D"
    "670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B"
    "E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9"
    "DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510"
    "15728E5A 8AACAA68 FFFFFFFF FFFFFFFF".replace(" ", ""),
    16,
)
RFC3526_GROUP14_G = 2
G = RFC3526_GROUP14_G


def dh_public(g: int, a: int, p: int) -> int:
    """Public value g^a mod p for secret exponent a."""
    return modpow(g, a, p)


def dh_shared(other_public: int, a: int, p: int) -> int:
    """Shared secret: the other side's public value raised to our secret a, mod p."""
    return modpow(other_public, a, p)
