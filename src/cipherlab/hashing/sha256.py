"""SHA-256 from scratch, following FIPS 180-4 (Secure Hash Standard, 2015).

Learning code only. It is slow and not constant-time. Everything else in
cipherlab uses ``hashlib.sha256``; this module exists to show how the
algorithm works, and is checked against NIST vectors and ``hashlib`` in
``tests/test_sha256.py``.

Section numbers in the comments refer to FIPS 180-4.
"""

from __future__ import annotations

# Section 4.2.2: SHA-256 constants. The first 32 bits of the fractional parts
# of the cube roots of the first 64 primes.
K: tuple[int, ...] = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)

# Section 5.3.3: initial hash value H(0). The first 32 bits of the fractional
# parts of the square roots of the first 8 primes.
H0: tuple[int, ...] = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)

MASK32 = 0xFFFFFFFF


# Section 3.2 and 2.2.2: operations on 32-bit words.
def _rotr(x: int, n: int) -> int:
    """ROTR^n(x): rotate right by n bits (Section 3.2, item 4)."""
    return ((x >> n) | (x << (32 - n))) & MASK32


# Section 4.1.2: SHA-256 functions.
def _ch(x: int, y: int, z: int) -> int:
    """Ch: for each bit, choose y if x is 1, otherwise z."""
    return (x & y) ^ (~x & z)


def _maj(x: int, y: int, z: int) -> int:
    """Maj: for each bit, the majority vote of x, y, z."""
    return (x & y) ^ (x & z) ^ (y & z)


def _big_sigma0(x: int) -> int:
    return _rotr(x, 2) ^ _rotr(x, 13) ^ _rotr(x, 22)


def _big_sigma1(x: int) -> int:
    return _rotr(x, 6) ^ _rotr(x, 11) ^ _rotr(x, 25)


def _small_sigma0(x: int) -> int:
    return _rotr(x, 7) ^ _rotr(x, 18) ^ (x >> 3)


def _small_sigma1(x: int) -> int:
    return _rotr(x, 17) ^ _rotr(x, 19) ^ (x >> 10)


def pad(data: bytes) -> bytes:
    """Section 5.1.1: pad the message to a multiple of 512 bits.

    Append a single 1 bit (the byte 0x80), then k zero bits, where k is the
    smallest value with (l + 1 + k) = 448 mod 512, then the message length l
    in bits as a 64-bit big-endian integer.
    """
    bit_len = len(data) * 8
    padded = data + b"\x80"
    padded += b"\x00" * ((56 - len(padded) % 64) % 64)
    padded += bit_len.to_bytes(8, "big")
    assert len(padded) % 64 == 0
    return padded


def _compress(state: list[int], block: bytes) -> list[int]:
    """Section 6.2.2: process one 512-bit block, returning the new state."""
    # Step 1: prepare the 64-entry message schedule W.
    w = [int.from_bytes(block[i : i + 4], "big") for i in range(0, 64, 4)]
    for t in range(16, 64):
        w.append(
            (_small_sigma1(w[t - 2]) + w[t - 7] + _small_sigma0(w[t - 15]) + w[t - 16]) & MASK32
        )

    # Step 2: initialise the eight working variables from the previous hash.
    a, b, c, d, e, f, g, h = state

    # Step 3: 64 rounds.
    for t in range(64):
        t1 = (h + _big_sigma1(e) + _ch(e, f, g) + K[t] + w[t]) & MASK32
        t2 = (_big_sigma0(a) + _maj(a, b, c)) & MASK32
        h = g
        g = f
        f = e
        e = (d + t1) & MASK32
        d = c
        c = b
        b = a
        a = (t1 + t2) & MASK32

    # Step 4: add the working variables into the intermediate hash value.
    return [(x + y) & MASK32 for x, y in zip(state, (a, b, c, d, e, f, g, h))]


def sha256(data: bytes) -> bytes:
    """Return the 32-byte SHA-256 digest of ``data`` (FIPS 180-4, Section 6.2)."""
    padded = pad(bytes(data))  # Section 5.1.1
    state = list(H0)  # Section 5.3.3
    # Section 5.2.1: parse into 512-bit (64-byte) blocks and process in order.
    for i in range(0, len(padded), 64):
        state = _compress(state, padded[i : i + 64])
    # Section 6.2.2, final step: H(N) is the concatenation of the 8 words.
    return b"".join(word.to_bytes(4, "big") for word in state)
