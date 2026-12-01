import hashlib
import random

import ecdsa as ref  # python-ecdsa: independent reference, tests only
import pytest
from ecdsa.util import sigdecode_der, sigencode_der, sigencode_strings, sigencode_strings_canonize

from cipherlab.ec import ecdsa
from cipherlab.ec.curve import SECP256K1, Point
from cipherlab.ec.keys import decode_point, encode_point, keygen
from cipherlab.modmath.arith import modinv

C = SECP256K1
N = C.n


def z_of(msg: bytes) -> int:
    return int.from_bytes(hashlib.sha256(msg).digest(), "big")


def strings_to_ints(sig):
    return int.from_bytes(sig[0], "big"), int.from_bytes(sig[1], "big")


def test_cross_check_with_python_ecdsa():
    """200 random keys and messages: ours verify there, theirs verify here, RFC 6979 outputs agree."""
    rng = random.Random(42)
    for _ in range(200):
        d, Q = keygen(rng)
        msg = rng.randbytes(rng.randrange(0, 100))
        digest = hashlib.sha256(msg).digest()
        z = int.from_bytes(digest, "big")
        sk = ref.SigningKey.from_secret_exponent(d, curve=ref.SECP256k1, hashfunc=hashlib.sha256)
        vk = ref.VerifyingKey.from_string(encode_point(Q, compressed=False), curve=ref.SECP256k1)
        assert vk.to_string("uncompressed") == encode_point(Q, compressed=False)

        ours = ecdsa.sign(d, z)
        assert vk.verify_digest(ecdsa.encode_der(ours), digest, sigdecode=sigdecode_der)

        theirs = strings_to_ints(sk.sign_digest(digest, sigencode=sigencode_strings))  # random k
        assert ecdsa.verify(Q, z, theirs)
        assert ecdsa.decode_der(sk.sign_digest(digest, sigencode=sigencode_der)) is not None

        theirs_det = strings_to_ints(
            sk.sign_digest_deterministic(digest, hashfunc=hashlib.sha256, sigencode=sigencode_strings_canonize)
        )
        assert ours == theirs_det


def test_rfc6979_matches_python_ecdsa_without_low_s():
    rng = random.Random(43)
    for _ in range(10):
        d, _ = keygen(rng)
        digest = hashlib.sha256(rng.randbytes(20)).digest()
        sk = ref.SigningKey.from_secret_exponent(d, curve=ref.SECP256k1, hashfunc=hashlib.sha256)
        theirs = strings_to_ints(sk.sign_digest_deterministic(digest, hashfunc=hashlib.sha256, sigencode=sigencode_strings))
        assert ecdsa.sign(d, int.from_bytes(digest, "big"), low_s=False) == theirs


def test_deterministic_and_low_s():
    d, Q = keygen(random.Random(44))
    for i in range(30):
        z = z_of(str(i).encode())
        sig = ecdsa.sign(d, z)
        assert sig == ecdsa.sign(d, z)
        assert sig[1] <= N // 2
        assert ecdsa.verify(Q, z, sig, require_low_s=True)


def test_tampering_fails():
    rng = random.Random(45)
    d, Q = keygen(rng)
    _, Q2 = keygen(rng)
    z = z_of(b"pay 1 coin to alice")
    r, s = ecdsa.sign(d, z)
    assert ecdsa.verify(Q, z, (r, s))
    assert not ecdsa.verify(Q, z_of(b"pay 9 coins to alice"), (r, s))
    assert not ecdsa.verify(Q2, z, (r, s))
    assert not ecdsa.verify(Q, z, (r, (s + 1) % N))
    assert not ecdsa.verify(Q, z, ((r + 1) % N, s))
    for bad in ((0, s), (r, 0), (N, s), (r, N)):
        assert not ecdsa.verify(Q, z, bad)


def test_der_round_trip_and_strictness():
    rng = random.Random(46)
    d, _ = keygen(rng)
    for i in range(200):
        sig = ecdsa.sign(d, z_of(str(i).encode()))
        der = ecdsa.encode_der(sig)
        assert ecdsa.decode_der(der) == sig
        assert sigdecode_der(der, N) == sig  # python-ecdsa parses ours
    assert ecdsa.encode_der((1, 0x80)) == bytes.fromhex("3007020101020200 80".replace(" ", ""))
    for bad in ("3007020101020200", "300602010102020080", "30070201010202008000",
                "3008020200010202 0080", "3007020181020200 80", "31070201010202008 0"):
        with pytest.raises(ValueError):
            ecdsa.decode_der(bytes.fromhex(bad.replace(" ", "")))


# ---- lessons ------------------------------------------------------------------------------

def test_lesson_nonce_reuse_leaks_private_key():
    """Stopped by never reusing a nonce: RFC 6979 deterministic nonces or a good RNG."""
    rng = random.Random(51)
    d, Q = keygen(rng)
    k = rng.randrange(1, N)
    z1, z2 = z_of(b"first message"), z_of(b"second message")
    r1, s1 = ecdsa.sign(d, z1, k=k, low_s=False)
    r2, s2 = ecdsa.sign(d, z2, k=k, low_s=False)
    assert r1 == r2  # the tell: same r in two signatures
    k_rec = (z1 - z2) * modinv(s1 - s2, N) % N
    d_rec = (s1 * k_rec - z1) * modinv(r1, N) % N
    assert (k_rec, d_rec) == (k, d)
    assert ecdsa.sign(d_rec, z_of(b"attacker's message")) == ecdsa.sign(d, z_of(b"attacker's message"))


def test_lesson_signature_malleability():
    """Stopped by low-S enforcement (Bitcoin BIP 62, BIP 146 LOW_S): only s <= n/2 is accepted."""
    d, Q = keygen(random.Random(52))
    z = z_of(b"tx")
    r, s = ecdsa.sign(d, z)
    twin = (r, N - s)  # made by anyone, without the key
    assert twin != (r, s)
    assert ecdsa.verify(Q, z, twin)  # plain ECDSA accepts both
    assert ecdsa.verify(Q, z, (r, s), require_low_s=True)
    assert not ecdsa.verify(Q, z, twin, require_low_s=True)


def test_lesson_signature_reveals_public_key():
    """Stopped only by not revealing signatures: a hashed address hides the key until the first spend."""
    rng = random.Random(53)
    for _ in range(10):
        d, Q = keygen(rng)
        z = z_of(rng.randbytes(16))
        sig = ecdsa.sign(d, z)
        cands = ecdsa.recover_public_keys(z, sig)
        assert Q in cands and 1 <= len(cands) <= 4
        assert all(ecdsa.verify(P, z, sig) for P in cands)


def test_lesson_invalid_points_rejected():
    """Stopped by validating every received point is on the curve before using it."""
    x = next(x for x in range(100) if pow((x**3 + 7) % C.p, (C.p - 1) // 2, C.p) != 1)
    with pytest.raises(ValueError):
        decode_point(b"\x02" + x.to_bytes(32, "big"))
    with pytest.raises(ValueError):
        decode_point(b"\x04" + C.G[0].to_bytes(32, "big") + (C.G[1] + 1).to_bytes(32, "big"))
    with pytest.raises(ValueError):
        Point(C, x, 1)
