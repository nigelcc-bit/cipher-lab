import hashlib

from cipherlab.hashing.commit import commit, verify

OUTCOMES = [b"supported", b"killed", b"weak", b"inconclusive"]


def test_round_trip():
    c, salt = commit(b"hello")
    assert len(c) == 32 and len(salt) == 32
    assert verify(c, salt, b"hello")


def test_wrong_message_salt_or_tag_fails():
    c, salt = commit(b"hello", tag=b"t1")
    assert verify(c, salt, b"hello", tag=b"t1")
    assert not verify(c, salt, b"hellp", tag=b"t1")
    bad_salt = bytes([salt[0] ^ 1]) + salt[1:]
    assert not verify(c, bad_salt, b"hello", tag=b"t1")
    assert not verify(c, salt, b"hello", tag=b"t2")
    assert not verify(c, salt, b"hello")  # default tag
    assert not verify(c, salt[:-1], b"hello", tag=b"t1")


def test_same_message_gives_different_commitments():
    c1, s1 = commit(b"same")
    c2, s2 = commit(b"same")
    assert s1 != s2 and c1 != c2


def test_tag_boundary_is_unambiguous():
    # Without a length prefix, tag b"ab" + message b"c" and tag b"abc" + message b""
    # would hash the same bytes when the salt is equal. The prefix separates them.
    _, salt = commit(b"")
    from cipherlab.hashing.commit import _digest

    assert _digest(b"c", salt, b"ab") != _digest(b"", salt, b"abc")


def test_unsalted_commitment_is_not_hiding():
    """Lesson: SHA256(message) over a small outcome set is broken by trying every option."""
    secret = b"killed"

    # Unsalted: the observer hashes every candidate and finds the match.
    unsalted = hashlib.sha256(secret).digest()
    recovered = [o for o in OUTCOMES if hashlib.sha256(o).digest() == unsalted]
    assert recovered == [secret]

    # Salted: the same attack finds nothing, because the observer lacks the 256-bit salt.
    salted, _salt = commit(secret)
    assert not any(hashlib.sha256(o).digest() == salted for o in OUTCOMES)
    # Even guessing the salt is hopeless: each candidate needs ~2^256 salt guesses.
    guesses = [commit(o)[0] for o in OUTCOMES for _ in range(100)]
    assert salted not in guesses
