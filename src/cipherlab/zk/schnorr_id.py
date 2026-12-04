"""Schnorr identification: an interactive zero-knowledge proof of knowing x with X = x*G.

1. Commit:    the prover picks k and sends R = k*G.
2. Challenge: the verifier sends c, uniform in [0, 2^c_bits).
3. Respond:   the prover sends s = k + c*x mod n.
4. Verify:    s*G == R + c*X.

- Special soundness: two accepting transcripts with the same R and different c
  give x = (s1 - s2) / (c1 - c2) mod n (``extract``). The same algebra as
  Lab 3's ECDSA nonce-reuse attack: one nonce, two answers, the key falls out.
- Honest-verifier zero-knowledge: ``simulate`` makes accepting transcripts
  without x by picking c and s first and solving for R = s*G - c*X. They have
  the same distribution as real ones, so a transcript teaches nothing.
- A prover without x can only guess c in advance (``cheating_prover``), and
  succeeds with probability 2^-c_bits per round.

Learning code only. Not constant-time.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from cipherlab.ec.curve import SECP256K1, Curve, Point, jacobian_scalar_mult


@dataclass(frozen=True)
class Transcript:
    R: Point
    c: int
    s: int


def _rng(rng):
    return rng or secrets.SystemRandom()


def prover_commit(curve: Curve = SECP256K1, rng=None) -> tuple[int, Point]:
    """Pick k uniform in [0, n) and return (k, R = k*G)."""
    k = _rng(rng).randrange(curve.n)
    return k, jacobian_scalar_mult(k, curve.generator)


def verifier_challenge(c_bits: int, rng=None) -> int:
    return _rng(rng).randrange(2**c_bits)


def prover_respond(k: int, c: int, x: int, curve: Curve = SECP256K1) -> int:
    return (k + c * x) % curve.n


def verify(X: Point, t: Transcript, curve: Curve = SECP256K1) -> bool:
    """s*G == R + c*X."""
    return jacobian_scalar_mult(t.s, curve.generator) == t.R + jacobian_scalar_mult(t.c, X)


def honest_transcript(x: int, c_bits: int, curve: Curve = SECP256K1, rng=None) -> Transcript:
    k, R = prover_commit(curve, rng)
    c = verifier_challenge(c_bits, rng)
    return Transcript(R, c, prover_respond(k, c, x, curve))


def extract(t1: Transcript, t2: Transcript, curve: Curve = SECP256K1) -> int:
    """Special soundness: same R, different c, so x = (s1 - s2) / (c1 - c2) mod n."""
    if t1.R != t2.R or t1.c == t2.c:
        raise ValueError("need two transcripts with the same R and different challenges")
    n = curve.n
    return (t1.s - t2.s) * pow((t1.c - t2.c) % n, -1, n) % n


def simulate(X: Point, c_bits: int, curve: Curve = SECP256K1, rng=None) -> Transcript:
    """An accepting transcript made WITHOUT x: choose c and s, then R = s*G - c*X."""
    r = _rng(rng)
    c = r.randrange(2**c_bits)
    s = r.randrange(curve.n)
    R = jacobian_scalar_mult(s, curve.generator) - jacobian_scalar_mult(c, X)
    return Transcript(R, c, s)


def cheating_prover(X: Point, c_bits: int, curve: Curve = SECP256K1, rng=None):
    """A prover without x: guess the challenge c_guess, prepare R for it, and answer s.

    Returns (R, c_guess, s). It passes exactly when the verifier's challenge
    equals c_guess (probability 2^-c_bits).
    """
    t = simulate(X, c_bits, curve, rng)
    return t.R, t.c, t.s
