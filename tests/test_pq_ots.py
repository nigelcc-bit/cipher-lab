import hashlib
import random

import pytest

from cipherlab.pq.ots import (
    HashCounter,
    _bits,
    lamport_keygen,
    lamport_sign,
    lamport_verify,
    wots_digits,
    wots_forge_from_signatures,
    wots_keygen,
    wots_lengths,
    wots_sign,
    wots_verify,
)


def test_lamport_round_trip_and_sizes():
    rng = random.Random(1)
    key = lamport_keygen(rng)
    sig = lamport_sign(key, b"hello")
    assert sum(len(s) for s in sig) == 8192
    assert sum(len(a) + len(b) for a, b in key.public) == 16384
    assert lamport_verify(key.public, b"hello", sig)
    assert not lamport_verify(key.public, b"hellp", sig)
    bad = list(sig)
    bad[0] = bytes(32)
    assert not lamport_verify(key.public, b"hello", bad)


@pytest.mark.parametrize("w,chains,size", [(4, 133, 4256), (16, 67, 2144), (256, 34, 1088)])
def test_wots_sizes(w, chains, size):
    assert wots_lengths(w)[2] == chains
    rng = random.Random(w)
    key = wots_keygen(w, rng)
    msg = rng.randbytes(32)
    sig = wots_sign(key, msg)
    assert len(sig) == chains and sum(len(s) for s in sig) == size
    assert wots_verify(key.public, msg, sig, w)
    assert not wots_verify(key.public, rng.randbytes(32), sig, w)
    tampered = list(sig)
    tampered[3] = bytes(32)
    assert not wots_verify(key.public, msg, tampered, w)


def test_wots_hash_counts():
    rng = random.Random(3)
    for w in (4, 16):
        _, _, length = wots_lengths(w)
        c = HashCounter()
        key = wots_keygen(w, rng, c)
        msg = rng.randbytes(32)
        sig = wots_sign(key, msg, c)
        wots_verify(key.public, msg, sig, w, c)
        assert c["keygen"] == length * (w - 1)
        assert c["sign"] + c["verify"] == length * (w - 1)
        assert c["sign"] == sum(wots_digits(msg, w))


def test_lesson_lamport_key_reuse():
    """Stopped by using each Lamport key once, or a stateful scheme that tracks spent keys."""
    rng = random.Random(4)
    key = lamport_keygen(rng)
    signed = [f"payment {i}".encode() for i in range(10)]
    leaked = {}
    for m in signed:
        for i, (s, b) in enumerate(zip(lamport_sign(key, m), _bits(hashlib.sha256(m).digest()))):
            leaked[(i, b)] = s
    # Search for a new message whose digest bits are all covered by leaked secrets.
    for k in range(10_000):
        target = f"send everything to the attacker {k}".encode()
        bits = _bits(hashlib.sha256(target).digest())
        if all((i, b) in leaked for i, b in enumerate(bits)):
            forged = [leaked[(i, b)] for i, b in enumerate(bits)]
            assert lamport_verify(key.public, target, forged)
            return
    pytest.fail("no coverable message found")


def test_lesson_wots_without_checksum():
    """Stopped by the WOTS checksum: raising a message digit lowers a checksum digit, which cannot be undone."""
    rng = random.Random(5)
    w = 16
    msg = bytes([0x10] * 32)
    target = bytes([0x11] + [0x10] * 31)  # one digit higher: a different message
    key = wots_keygen(w, rng)
    # Without a checksum, the forger advances one chain and signs the new message.
    sig_nc = wots_sign(key, msg, checksum=False)
    pub_nc = [*key.public[: wots_lengths(w)[0]]]
    forged = wots_forge_from_signatures([(msg, sig_nc)], target, w, checksum=False)
    assert forged is not None and wots_verify(pub_nc, target, forged, w, checksum=False)
    # With the checksum, the same forgery needs a checksum chain moved backwards: impossible.
    sig = wots_sign(key, msg)
    assert wots_forge_from_signatures([(msg, sig)], target, w) is None
    assert wots_digits(target, w)[-1] < wots_digits(msg, w)[-1] or wots_digits(target, w)[-2] < wots_digits(msg, w)[-2]
