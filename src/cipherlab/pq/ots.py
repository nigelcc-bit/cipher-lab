"""Hash-based one-time signatures: Lamport and WOTS+-style Winternitz, with SHA-256 and n = 32.

Security rests only on the hash function: Shor's algorithm does not apply,
and Grover only gives a square-root speedup (Lab 1). Each key may sign ONE
message; reuse leaks secrets (see the lesson tests and experiments).

Hash calls are counted by a ``HashCounter`` so the experiments can check the
cost formulas.

Learning code only. Never use these to protect real funds.
"""

from __future__ import annotations

import hashlib
import math
import secrets
from collections import Counter
from dataclasses import dataclass

N = 32  # bytes per hash output and per secret


class HashCounter(Counter):
    """Counts SHA-256 calls by purpose (keygen, sign, verify, ...)."""

    def sha(self, purpose: str, data: bytes) -> bytes:
        self[purpose] += 1
        return hashlib.sha256(data).digest()


def _bits(digest: bytes) -> list[int]:
    return [(digest[i // 8] >> (7 - i % 8)) & 1 for i in range(8 * len(digest))]


# ---------- Lamport ----------


@dataclass
class LamportKey:
    secret: list[tuple[bytes, bytes]]  # 256 pairs
    public: list[tuple[bytes, bytes]]  # their hashes


def lamport_keygen(rng=None, counter: HashCounter | None = None) -> LamportKey:
    """256 pairs of 32-byte secrets; the public key is the 512 hashes (16,384 bytes)."""
    c = counter if counter is not None else HashCounter()
    rb = (lambda k: rng.randbytes(k)) if rng is not None else secrets.token_bytes
    secret = [(rb(N), rb(N)) for _ in range(256)]
    public = [(c.sha("keygen", a), c.sha("keygen", b)) for a, b in secret]
    return LamportKey(secret, public)


def lamport_sign(key: LamportKey, message: bytes, counter: HashCounter | None = None) -> list[bytes]:
    """Reveal one secret from each pair, chosen by the bits of SHA256(message): 256 x 32 = 8,192 bytes."""
    c = counter if counter is not None else HashCounter()
    bits = _bits(c.sha("sign", message))
    return [key.secret[i][b] for i, b in enumerate(bits)]


def lamport_verify(public: list[tuple[bytes, bytes]], message: bytes, sig: list[bytes],
                   counter: HashCounter | None = None) -> bool:
    c = counter if counter is not None else HashCounter()
    if len(sig) != 256:
        return False
    bits = _bits(c.sha("verify", message))
    return all(c.sha("verify", s) == public[i][b] for i, (s, b) in enumerate(zip(sig, bits)))


# ---------- WOTS+-style Winternitz ----------


def wots_lengths(w: int, n: int = N) -> tuple[int, int, int]:
    """(len1, len2, len): len1 = ceil(8n / log2 w), len2 = floor(log2(len1 (w - 1)) / log2 w) + 1."""
    lg = int(math.log2(w))
    if 2**lg != w or w < 4:
        raise ValueError("w must be a power of two, at least 4")
    len1 = math.ceil(8 * n / lg)
    len2 = math.floor(math.log2(len1 * (w - 1)) / lg) + 1
    return len1, len2, len1 + len2


def _base_w(data: bytes, w: int, out_len: int) -> list[int]:
    lg = int(math.log2(w))
    total = int.from_bytes(data, "big")
    nbits = 8 * len(data)
    return [(total >> (nbits - lg * (i + 1))) & (w - 1) for i in range(out_len)]


def wots_digits(msg32: bytes, w: int, checksum: bool = True) -> list[int]:
    """Base-w digits of the 32-byte message, then (with ``checksum``) the base-w digits of
    sum(w - 1 - d_i), most significant first, padded to len2 digits.

    Why the checksum: a signature reveals chain i at step d_i, and anyone can hash
    forward. Without a checksum, a forger could raise any digit and sign a new
    message. Raising a message digit lowers the checksum, and a checksum digit can
    only be pushed forward, never back; so every forgery has to move some digit
    backwards, which needs a preimage.
    """
    len1, len2, _ = wots_lengths(w, len(msg32))
    d = _base_w(msg32, w, len1)
    if not checksum:
        return d
    csum = sum(w - 1 - x for x in d)
    lg = int(math.log2(w))
    return d + [(csum >> (lg * (len2 - 1 - j))) & (w - 1) for j in range(len2)]


def _chain(x: bytes, start: int, steps: int, chain_idx: int, c: HashCounter, purpose: str) -> bytes:
    """Apply the step function ``steps`` times from position ``start``.
    Step: SHA256(b"wots" || chain index || position || x), a simplified WOTS+ chaining (not RFC 8391's)."""
    for j in range(start, start + steps):
        x = c.sha(purpose, b"wots" + chain_idx.to_bytes(2, "big") + j.to_bytes(2, "big") + x)
    return x


@dataclass
class WotsKey:
    w: int
    secret: list[bytes]
    public: list[bytes]  # chain tops, len x 32 bytes


def wots_keygen(w: int = 16, rng=None, counter: HashCounter | None = None) -> WotsKey:
    """len secrets; the public key is each chain hashed w - 1 times (len * (w - 1) hash calls)."""
    c = counter if counter is not None else HashCounter()
    _, _, length = wots_lengths(w)
    rb = (lambda k: rng.randbytes(k)) if rng is not None else secrets.token_bytes
    secret = [rb(N) for _ in range(length)]
    public = [_chain(s, 0, w - 1, i, c, "keygen") for i, s in enumerate(secret)]
    return WotsKey(w, secret, public)


def wots_sign(key: WotsKey, msg32: bytes, counter: HashCounter | None = None, checksum: bool = True) -> list[bytes]:
    """Walk chain i forward d_i steps from its secret. Signature: len x 32 bytes."""
    c = counter if counter is not None else HashCounter()
    d = wots_digits(msg32, key.w, checksum)
    return [_chain(key.secret[i], 0, di, i, c, "sign") for i, di in enumerate(d)]


def wots_public_from_sig(sig: list[bytes], msg32: bytes, w: int, counter: HashCounter | None = None,
                         checksum: bool = True) -> list[bytes]:
    """Walk each chain the rest of the way, w - 1 - d_i steps, recovering the public key."""
    c = counter if counter is not None else HashCounter()
    d = wots_digits(msg32, w, checksum)
    if len(sig) != len(d):
        raise ValueError("wrong signature length")
    return [_chain(s, di, w - 1 - di, i, c, "verify") for i, (s, di) in enumerate(zip(sig, d))]


def wots_verify(public: list[bytes], msg32: bytes, sig: list[bytes], w: int, counter: HashCounter | None = None,
                checksum: bool = True) -> bool:
    try:
        return wots_public_from_sig(sig, msg32, w, counter, checksum) == public
    except ValueError:
        return False


def wots_compress_public(public: list[bytes]) -> bytes:
    """One 32-byte value for a WOTS public key (a simplified stand-in for RFC 8391's L-tree)."""
    return hashlib.sha256(b"wots-pk" + b"".join(public)).digest()


def wots_forge_from_signatures(sigs: list[tuple[bytes, list[bytes]]], target32: bytes, w: int,
                               checksum: bool = True) -> list[bytes] | None:
    """Forge a signature on ``target32`` from earlier signatures by the same key, if possible:
    for each chain take an earlier signature whose digit is at or below the target's and hash forward."""
    t = wots_digits(target32, w, checksum)
    known = [wots_digits(m, w, checksum) for m, _ in sigs]
    out = []
    for i, ti in enumerate(t):
        best = None
        for (_, s), d in zip(sigs, known):
            if d[i] <= ti and (best is None or d[i] > best[0]):
                best = (d[i], s[i])
        if best is None:
            return None
        out.append(_chain(best[1], best[0], ti - best[0], i, HashCounter(), "forge"))
    return out
