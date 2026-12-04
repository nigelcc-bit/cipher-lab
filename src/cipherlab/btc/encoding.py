"""Bitcoin hashes and encodings: RIPEMD-160, hash160, hash256, Base58Check, Bech32/Bech32m.

- RIPEMD-160 in pure Python, from the RIPEMD-160 specification (Dobbertin,
  Bosselaers and Preneel, 1996), because OpenSSL 3 often disables it in
  hashlib. Checked against the test vectors in Bitcoin Core's
  src/test/crypto_tests.cpp and against hashlib when available.
- Bech32 (BIP-173) and Bech32m (BIP-350), checked against every valid and
  invalid vector in those BIPs (tests/vectors/).

Learning code only. Never use it to derive addresses for real funds.
"""

from __future__ import annotations

import hashlib

# ---------- RIPEMD-160 ----------

_M32 = 0xFFFFFFFF

# Message word order for the left (R) and right (RP) lines, 5 rounds of 16 steps.
_R = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
]
_RP = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
]
# Left-rotation amounts.
_S = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
]
_SP = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
]
_K = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]  # left line, per round
_KP = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]  # right line, per round
_H0 = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)


def _rol(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & _M32


def _f(j: int, x: int, y: int, z: int) -> int:
    """The five boolean functions, one per round of 16 steps."""
    if j < 16:
        return x ^ y ^ z
    if j < 32:
        return (x & y) | (~x & z)
    if j < 48:
        return (x | (~y & _M32)) ^ z
    if j < 64:
        return (x & z) | (y & ~z)
    return x ^ (y | (~z & _M32))


def _compress(h: list[int], block: bytes) -> list[int]:
    X = [int.from_bytes(block[i : i + 4], "little") for i in range(0, 64, 4)]
    al, bl, cl, dl, el = h
    ar, br, cr, dr, er = h
    for j in range(80):
        rnd = j // 16
        # Left line: f_j, K_rnd.
        t = _rol((al + _f(j, bl, cl, dl) + X[_R[j]] + _K[rnd]) & _M32, _S[j])
        t = (t + el) & _M32
        al, el, dl, cl, bl = el, dl, _rol(cl, 10), bl, t
        # Right line: f_{79-j}, K'_rnd.
        t = _rol((ar + _f(79 - j, br, cr, dr) + X[_RP[j]] + _KP[rnd]) & _M32, _SP[j])
        t = (t + er) & _M32
        ar, er, dr, cr, br = er, dr, _rol(cr, 10), br, t
    t = (h[1] + cl + dr) & _M32
    return [t, (h[2] + dl + er) & _M32, (h[3] + el + ar) & _M32,
            (h[4] + al + br) & _M32, (h[0] + bl + cr) & _M32]


def ripemd160(data: bytes) -> bytes:
    """RIPEMD-160 digest (20 bytes). MD4-style padding with a little-endian bit length."""
    data = bytes(data)
    msg = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + (8 * len(data)).to_bytes(8, "little")
    h = list(_H0)
    for i in range(0, len(msg), 64):
        h = _compress(h, msg[i : i + 64])
    return b"".join(x.to_bytes(4, "little") for x in h)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hash160(data: bytes) -> bytes:
    """RIPEMD160(SHA256(x)): the 20-byte hash in P2PKH, P2SH and P2WPKH."""
    return ripemd160(sha256(data))


def hash256(data: bytes) -> bytes:
    """SHA256(SHA256(x)): txids, block hashes, Base58Check checksums."""
    return sha256(sha256(data))


# ---------- Base58Check ----------

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58_ALPHABET[r] + out
    pad = len(data) - len(data.lstrip(b"\x00"))
    return "1" * pad + out


def b58decode(s: str) -> bytes:
    n = 0
    for ch in s:
        i = B58_ALPHABET.find(ch)
        if i < 0:
            raise ValueError(f"invalid Base58 character {ch!r}")
        n = n * 58 + i
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + body


def b58check_encode(payload: bytes) -> str:
    """Base58 of payload || first 4 bytes of hash256(payload)."""
    return b58encode(payload + hash256(payload)[:4])


def b58check_decode(s: str) -> bytes:
    raw = b58decode(s)
    if len(raw) < 4:
        raise ValueError("too short for Base58Check")
    payload, check = raw[:-4], raw[-4:]
    if hash256(payload)[:4] != check:
        raise ValueError("bad Base58Check checksum")
    return payload


# ---------- Bech32 / Bech32m (BIP-173, BIP-350) ----------

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_CONST = 1
BECH32M_CONST = 0x2BC830A3
_GEN = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]


def _polymod(values) -> int:
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= _GEN[i] if (top >> i) & 1 else 0
    return chk


def _hrp_expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def bech32_encode(hrp: str, data: list[int], spec: str = "bech32") -> str:
    const = BECH32M_CONST if spec == "bech32m" else BECH32_CONST
    values = _hrp_expand(hrp) + list(data)
    pm = _polymod(values + [0] * 6) ^ const
    checksum = [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(BECH32_CHARSET[d] for d in list(data) + checksum)


def bech32_decode(s: str) -> tuple[str, list[int], str]:
    """Decode a Bech32 or Bech32m string. Returns ``(hrp, data, spec)``; raises ValueError if invalid."""
    if any(ord(c) < 33 or ord(c) > 126 for c in s):
        raise ValueError("character out of range")
    if s.lower() != s and s.upper() != s:
        raise ValueError("mixed case")
    s = s.lower()
    pos = s.rfind("1")
    if pos < 1 or pos + 7 > len(s) or len(s) > 90:
        raise ValueError("bad separator position or length")
    hrp, rest = s[:pos], s[pos + 1 :]
    if any(c not in BECH32_CHARSET for c in rest):
        raise ValueError("invalid data character")
    data = [BECH32_CHARSET.find(c) for c in rest]
    pm = _polymod(_hrp_expand(hrp) + data)
    if pm == BECH32_CONST:
        spec = "bech32"
    elif pm == BECH32M_CONST:
        spec = "bech32m"
    else:
        raise ValueError("invalid checksum")
    return hrp, data[:-6], spec


def convertbits(data, frombits: int, tobits: int, pad: bool = True) -> list[int]:
    """Regroup bits (e.g. 8-bit bytes to 5-bit groups). Without ``pad``, reject non-zero or excess padding."""
    acc = bits = 0
    out = []
    maxv = (1 << tobits) - 1
    for v in data:
        if v < 0 or v >> frombits:
            raise ValueError("value out of range")
        acc = (acc << frombits) | v
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maxv)
    if pad:
        if bits:
            out.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise ValueError("invalid padding")
    return out


def segwit_decode(hrp: str, addr: str) -> tuple[int, bytes]:
    """Decode a SegWit address for the given HRP. Returns ``(witness_version, program)``."""
    got_hrp, data, spec = bech32_decode(addr)
    if got_hrp != hrp:
        raise ValueError("wrong human-readable part")
    if not data:
        raise ValueError("empty data section")
    version = data[0]
    if version > 16:
        raise ValueError("invalid witness version")
    program = bytes(convertbits(data[1:], 5, 8, pad=False))
    if not 2 <= len(program) <= 40:
        raise ValueError("invalid program length")
    if version == 0 and len(program) not in (20, 32):
        raise ValueError("invalid program length for witness version 0")
    if (version == 0) != (spec == "bech32"):
        raise ValueError("wrong checksum variant for this witness version")
    return version, program


def segwit_encode(hrp: str, version: int, program: bytes) -> str:
    """Encode a SegWit address: Bech32 for version 0, Bech32m for versions 1 to 16."""
    spec = "bech32" if version == 0 else "bech32m"
    addr = bech32_encode(hrp, [version] + convertbits(program, 8, 5), spec)
    segwit_decode(hrp, addr)  # round-trip check
    return addr


def witness_script(version: int, program: bytes) -> bytes:
    """scriptPubKey for a witness program: OP_n (OP_0 = 0x00, OP_1..OP_16 = 0x51..0x60) then a push."""
    op = 0 if version == 0 else 0x50 + version
    return bytes([op, len(program)]) + program
