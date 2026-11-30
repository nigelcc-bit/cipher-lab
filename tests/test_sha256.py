import hashlib
import random

import pytest

from cipherlab.hashing.sha256 import pad, sha256

# NIST FIPS 180-4 example vectors (also in NIST CSRC "Example Values" and FIPS 180-2 App. B).
NIST_VECTORS = [
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    ),
]


@pytest.mark.parametrize("message,expected", NIST_VECTORS)
def test_nist_vectors(message, expected):
    assert sha256(message).hex() == expected


@pytest.mark.slow
def test_nist_million_a():
    expected = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    assert sha256(b"a" * 1_000_000).hex() == expected


@pytest.mark.parametrize("n", [0, 1, 55, 56, 63, 64, 119, 120, 127, 128])
def test_padding_edge_cases(n):
    data = bytes(range(256))[:n] if n <= 256 else b"x" * n
    padded = pad(data)
    assert len(padded) % 64 == 0
    # 55 bytes is the longest message that fits in one block with padding.
    expected_blocks = (n + 1 + 8 + 63) // 64
    assert len(padded) // 64 == expected_blocks
    assert sha256(data) == hashlib.sha256(data).digest()


def test_fuzz_against_hashlib():
    rng = random.Random(20261130)
    lengths = [rng.randint(0, 300) for _ in range(2_000 - 6)] + [55, 56, 63, 64, 119, 120]
    for n in lengths:
        data = rng.randbytes(n)
        assert sha256(data) == hashlib.sha256(data).digest(), n
