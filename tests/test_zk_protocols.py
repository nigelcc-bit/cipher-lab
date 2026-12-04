import hashlib
import itertools
import random

import pytest

from cipherlab.ec.keys import keygen
from cipherlab.zk import fiat_shamir as fs
from cipherlab.zk import schnorr_id as sid
from cipherlab.zk import shamir


# ---------- Schnorr identification ----------

def test_completeness():
    rng = random.Random(1)
    for _ in range(20):
        x, X = keygen(rng)
        assert sid.verify(X, sid.honest_transcript(x, 128, rng=rng))


def test_extract_special_soundness():
    rng = random.Random(2)
    x, X = keygen(rng)
    k, R = sid.prover_commit(rng=rng)
    t1 = sid.Transcript(R, 5, sid.prover_respond(k, 5, x))
    t2 = sid.Transcript(R, 9, sid.prover_respond(k, 9, x))
    assert sid.verify(X, t1) and sid.verify(X, t2)
    assert sid.extract(t1, t2) == x
    with pytest.raises(ValueError):
        sid.extract(t1, t1)


def test_simulated_transcripts_verify_without_x():
    rng = random.Random(3)
    _, X = keygen(rng)
    for _ in range(20):
        assert sid.verify(X, sid.simulate(X, 128, rng=rng))


def test_cheating_prover_passes_only_on_its_guess():
    rng = random.Random(4)
    _, X = keygen(rng)
    R, c_guess, s = sid.cheating_prover(X, 4, rng=rng)
    assert sid.verify(X, sid.Transcript(R, c_guess, s))
    assert not sid.verify(X, sid.Transcript(R, (c_guess + 1) % 16, s))


# ---------- Fiat-Shamir ----------

def test_strong_fiat_shamir_round_trip():
    rng = random.Random(5)
    x, X = keygen(rng)
    proof = fs.prove(x, b"msg", rng=rng)
    assert fs.verify(X, proof, b"msg")
    assert not fs.verify(X, proof, b"other message")
    _, X2 = keygen(rng)
    assert not fs.verify(X2, proof, b"msg")


def test_lesson_weak_fiat_shamir_forgery():
    """Stopped by strong Fiat-Shamir: hash the statement X (and G, and the message) into the challenge."""
    rng = random.Random(6)
    X, proof = fs.forge_weak(rng=rng)
    assert fs.verify(X, proof, weak=True)  # a "proof of knowledge" nobody could have made honestly
    assert not fs.verify(X, proof)  # strong Fiat-Shamir rejects it


def test_fs_test_selection():
    a = fs.fs_test_selection(b"circuit v1", 100)
    assert a == fs.fs_test_selection(b"circuit v1", 100) and len(a) == 100
    assert a != fs.fs_test_selection(b"circuit v2", 100)
    assert a[0] == int.from_bytes(hashlib.shake_256(b"circuit v1").digest(8), "big")


# ---------- Shamir ----------

P127 = 2**127 - 1


def test_any_t_shares_rebuild():
    rng = random.Random(7)
    secret = rng.randrange(P127)
    shares = shamir.split(secret, 3, 5, P127, rng)
    for k in (3, 4, 5):
        for combo in itertools.combinations(shares, k):
            assert shamir.combine(combo, P127) == secret


def test_t_minus_1_shares_give_wrong_answer():
    rng = random.Random(8)
    secret = rng.randrange(P127)
    shares = shamir.split(secret, 3, 5, P127, rng)
    assert all(shamir.combine(c, P127) != secret for c in itertools.combinations(shares, 2))


def test_t_equals_n_and_errors():
    rng = random.Random(9)
    shares = shamir.split(123456789, 4, 4, P127, rng)
    assert shamir.combine(shares, P127) == 123456789
    assert shamir.combine(shares[:3], P127) != 123456789
    with pytest.raises(ValueError):
        shamir.split(42, 5, 4, 257, rng)
    with pytest.raises(ValueError):
        shamir.split(42, 2, 3, 256, rng)
    with pytest.raises(ValueError):
        shamir.combine([(1, 2), (1, 3)], 257)
