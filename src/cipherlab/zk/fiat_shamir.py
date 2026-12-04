"""Fiat-Shamir: make Schnorr identification non-interactive by letting a hash play the verifier.

Strong Fiat-Shamir: c = H_tag(G || X || R || message), with Lab 3's tagged
hash. This is the same structure as a BIP-340 Schnorr signature, where
e = hash_BIP0340/challenge(R || P || m) also commits to the public key.

Weak Fiat-Shamir hashes only R (leaving out the statement X). Then a forger
can choose X after the fact and "prove" knowledge of a secret nobody has
(``forge_weak``). Dao, Miller, Wright and Grubbs, "Weak Fiat-Shamir Attacks on
Modern Proof Systems", IEEE S&P 2023 (https://eprint.iacr.org/2023/691),
found 36 weak Fiat-Shamir implementations affecting 12 proof systems.

``fs_test_selection`` is the whitepaper's fuzz-testing idea: derive test
inputs from SHAKE256 seeded with the thing under test, so the prover cannot
pick easy tests.

Learning code only.
"""

from __future__ import annotations

import hashlib
import secrets

from cipherlab.ec.curve import SECP256K1, Curve, Point, jacobian_scalar_mult
from cipherlab.ec.keys import encode_point
from cipherlab.ec.schnorr import tagged_hash

TAG = "cipherlab/zk/fiat-shamir/v1"


def _enc(P: Point) -> bytes:
    return b"\x00" if P.is_infinity else encode_point(P)


def challenge_strong(X: Point, R: Point, message: bytes = b"", curve: Curve = SECP256K1) -> int:
    """c = H_tag(G || X || R || message) mod n."""
    return int.from_bytes(tagged_hash(TAG, _enc(curve.generator) + _enc(X) + _enc(R) + message), "big") % curve.n


def challenge_weak(R: Point, curve: Curve = SECP256K1) -> int:
    """The mistake: c = H_tag(R) mod n, with the statement X left out."""
    return int.from_bytes(tagged_hash(TAG, _enc(R)), "big") % curve.n


def prove(x: int, message: bytes = b"", curve: Curve = SECP256K1, rng=None, weak: bool = False) -> tuple[Point, int]:
    """Non-interactive proof (R, s) of knowing x for X = x*G."""
    X = jacobian_scalar_mult(x, curve.generator)
    k = (rng or secrets.SystemRandom()).randrange(1, curve.n)
    R = jacobian_scalar_mult(k, curve.generator)
    c = challenge_weak(R, curve) if weak else challenge_strong(X, R, message, curve)
    return R, (k + c * x) % curve.n


def verify(X: Point, proof: tuple[Point, int], message: bytes = b"", curve: Curve = SECP256K1, weak: bool = False) -> bool:
    R, s = proof
    c = challenge_weak(R, curve) if weak else challenge_strong(X, R, message, curve)
    return jacobian_scalar_mult(s, curve.generator) == R + jacobian_scalar_mult(c, X)


def forge_weak(curve: Curve = SECP256K1, rng=None) -> tuple[Point, tuple[Point, int]]:
    """Forge a weak-Fiat-Shamir proof for a public key whose secret nobody knows.

    Pick r and s, set R = r*G and c = H(R), then X = (s*G - R) / c. Since
    s*G = R + c*X by construction, (R, s) verifies for X; and X's discrete log
    is (s - r)/c, which the forger knows only because it chose X last.
    """
    rnd = rng or secrets.SystemRandom()
    n = curve.n
    while True:
        r, s = rnd.randrange(1, n), rnd.randrange(1, n)
        R = jacobian_scalar_mult(r, curve.generator)
        c = challenge_weak(R, curve)
        if c == 0:
            continue
        X = jacobian_scalar_mult(pow(c, -1, n), jacobian_scalar_mult(s, curve.generator) - R)
        if not X.is_infinity:
            return X, (R, s)


def fs_test_selection(seed_bytes: bytes, n_tests: int, bytes_per_test: int = 8) -> list[int]:
    """Test inputs derived from SHAKE256(seed_bytes): the tests depend on the thing being tested.

    Each test is a ``bytes_per_test``-byte big-endian integer from the
    SHAKE256 output stream (hashlib.shake_256).
    """
    stream = hashlib.shake_256(seed_bytes).digest(n_tests * bytes_per_test)
    return [int.from_bytes(stream[i * bytes_per_test : (i + 1) * bytes_per_test], "big") for i in range(n_tests)]
