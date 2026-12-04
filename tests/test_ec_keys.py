import random

import pytest

from cipherlab.ec.curve import SECP256K1
from cipherlab.ec.keys import decode_point, encode_point, keygen, lift_x, sqrt_mod_p

C = SECP256K1
G = C.generator


def test_keygen_range_and_default():
    rng = random.Random(1)
    for _ in range(20):
        d, Q = keygen(rng)
        assert 1 <= d < C.n and Q == d * G
    d, Q = keygen()  # secrets
    assert 1 <= d < C.n and Q == d * G


def test_round_trip():
    rng = random.Random(2)
    for _ in range(50):
        _, Q = keygen(rng)
        for compressed in (True, False):
            data = encode_point(Q, compressed)
            assert len(data) == (33 if compressed else 65)
            assert decode_point(data) == Q


def test_generator_compressed():
    data = encode_point(G)
    assert data[0] in (2, 3)
    assert data[1:].hex() == "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    assert data[0] == 2  # Gy is even
    assert encode_point(G, compressed=False)[0] == 4


def test_sqrt_mod_p():
    rng = random.Random(3)
    for _ in range(50):
        y = rng.randrange(C.p)
        r = sqrt_mod_p(y * y % C.p, C.p)
        assert r in (y, C.p - y)
    with pytest.raises(ValueError):
        sqrt_mod_p(7, 13)  # 13 = 1 mod 4 and 7 is not a square mod 13
    assert sqrt_mod_p(10, 13) ** 2 % 13 == 10  # p = 1 mod 4 uses Tonelli-Shanks


def test_decode_rejects_garbage():
    with pytest.raises(ValueError):
        decode_point(b"\x05" + bytes(32))
    with pytest.raises(ValueError):
        decode_point(encode_point(G)[:-1])
    with pytest.raises(ValueError):
        encode_point(C.infinity)
    with pytest.raises(ValueError):
        lift_x(C.p)
