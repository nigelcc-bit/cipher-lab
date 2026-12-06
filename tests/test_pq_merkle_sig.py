import copy
import random

import pytest

from cipherlab.pq.merkle_sig import MerkleSignature, MerkleSigner, _digest, verify
from cipherlab.pq.ots import wots_forge_from_signatures


@pytest.fixture(scope="module")
def signer():
    return MerkleSigner(3, 16, random.Random(1))


def test_all_leaves_sign_and_verify_then_refuse():
    s = MerkleSigner(3, 16, random.Random(2))
    sigs = [(f"msg {i}".encode(), s.sign(f"msg {i}".encode())) for i in range(8)]
    assert [sig.index for _, sig in sigs] == list(range(8))
    assert all(verify(s.root, m, sig, 3) for m, sig in sigs)
    with pytest.raises(RuntimeError):
        s.sign(b"one too many")  # signature 2^h + 1


def test_refuses_index_reuse_and_rejects_tampering():
    s = MerkleSigner(3, 16, random.Random(3))
    sig = s.sign(b"pay alice")
    with pytest.raises(RuntimeError):
        s.sign(b"pay mallory", index=0)
    assert not verify(s.root, b"pay mallory", sig, 3)
    bad_path = list(sig.auth_path)
    bad_path[1] = bytes(32)
    assert not verify(s.root, b"pay alice", MerkleSignature(sig.index, sig.r, sig.wots_sig, bad_path), 3)
    assert not verify(s.root, b"pay alice", MerkleSignature(1, sig.r, sig.wots_sig, sig.auth_path), 3)


def test_size_layout():
    s = MerkleSigner(2, 16, random.Random(4))
    assert len(s.sign(b"x").serialize()) == 4 + 32 + 67 * 32 + 2 * 32
    # For h = 10 the same layout gives 4 + 32 + 2144 + 320 = 2,500 bytes (checked in the experiments).


def test_lesson_state_loss_reuses_a_leaf():
    """Stopped by never restoring signer state from a stale backup (careful state handling),
    or by stateless hash-based signatures such as SLH-DSA."""
    rng = random.Random(5)
    live = MerkleSigner(3, 16, rng)
    backup = copy.deepcopy(live)  # snapshot taken before any signatures
    first = live.sign(b"invoice 1")
    restored = copy.deepcopy(backup)
    second = restored.sign(b"invoice 2")  # the restored signer thinks leaf 0 is still unused
    assert first.index == second.index == 0  # one-time key used twice

    # One reuse is not enough to forge in practice (WOTS keeps a checksum), but a signer that is
    # restored from the same snapshot again and again keeps reusing leaf 0.
    seen = [(_digest(first.r, live.root, 0, b"invoice 1"), first.wots_sig),
            (_digest(second.r, live.root, 0, b"invoice 2"), second.wots_sig)]
    for k in range(3, 9):
        again = copy.deepcopy(backup)
        sig = again.sign(f"invoice {k}".encode())
        seen.append((_digest(sig.r, live.root, 0, f"invoice {k}".encode()), sig.wots_sig))
    target = b"send all funds to the attacker"
    for _ in range(20_000):  # the attacker picks r freely
        r = rng.randbytes(32)
        forged = wots_forge_from_signatures(seen, _digest(r, live.root, 0, target), 16)
        if forged is not None:
            assert verify(live.root, target, MerkleSignature(0, r, forged, first.auth_path), 3)
            return
    pytest.fail("no forgery found")
