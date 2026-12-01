import csv
import hashlib
import random
from pathlib import Path

import pytest

from cipherlab.ec import schnorr
from cipherlab.ec.curve import SECP256K1, Point
from cipherlab.ec.keys import keygen

VECTORS = Path(__file__).resolve().parent / "vectors" / "bip340_test_vectors.csv"
VECTORS_SHA256 = "34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d"  # see vectors/README.md
C = SECP256K1


def load_vectors():
    assert hashlib.sha256(VECTORS.read_bytes()).hexdigest() == VECTORS_SHA256
    with open(VECTORS, newline="") as f:
        return list(csv.DictReader(f))


ROWS = load_vectors()


def test_vector_file_shape():
    assert len(ROWS) == 19
    assert sum(bool(r["secret key"]) for r in ROWS) == 8
    assert sum(r["verification result"] == "TRUE" for r in ROWS) == 9


@pytest.mark.parametrize("row", ROWS, ids=[r["index"] for r in ROWS])
def test_bip340_vector(row):
    pk = bytes.fromhex(row["public key"])
    msg = bytes.fromhex(row["message"])
    sig = bytes.fromhex(row["signature"])
    expected = row["verification result"] == "TRUE"
    if row["secret key"]:
        sk = bytes.fromhex(row["secret key"])
        assert schnorr.pubkey(sk) == pk
        assert schnorr.sign(sk, msg, bytes.fromhex(row["aux_rand"])) == sig
    assert schnorr.verify(pk, msg, sig) is expected


def test_tagged_hash_definition():
    t = hashlib.sha256(b"BIP0340/challenge").digest()
    assert schnorr.tagged_hash("BIP0340/challenge", b"x") == hashlib.sha256(t + t + b"x").digest()
    assert schnorr.tagged_hash("BIP0340/aux", b"x") != schnorr.tagged_hash("BIP0340/nonce", b"x")


def test_round_trip_and_tampering():
    rng = random.Random(61)
    for _ in range(20):
        d, _ = keygen(rng)
        msg, aux = rng.randbytes(rng.randrange(0, 80)), rng.randbytes(32)
        pk = schnorr.pubkey(d)
        sig = schnorr.sign(d, msg, aux)
        assert len(sig) == 64 and len(pk) == 32
        assert schnorr.verify(pk, msg, sig)
        assert not schnorr.verify(pk, msg + b"!", sig)
        assert not schnorr.verify(pk, msg, sig[:63] + bytes([sig[63] ^ 1]))


def test_lesson_rogue_key_attack_on_naive_aggregation():
    """Stopped by MuSig-style key aggregation (MuSig2, BIP-327), which commits to every key with coefficients."""
    rng = random.Random(62)
    _, P_victim = keygen(rng)
    x = rng.randrange(1, C.n)
    # The attacker announces P_attacker = xG - P_victim, after seeing the victim's key.
    P_attacker = x * C.generator - P_victim
    joint = P_victim + P_attacker  # naive aggregation: just add the keys
    assert joint == x * C.generator  # the attacker knows the whole "joint" secret
    msg = b"send all the joint funds to the attacker"
    forged = schnorr.sign(x, msg, rng.randbytes(32))  # signed alone, no victim involved
    assert schnorr.verify(joint.x.to_bytes(32, "big"), msg, forged)
    assert isinstance(P_attacker, Point)
