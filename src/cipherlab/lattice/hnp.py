"""The hidden number problem (HNP) and lattice recovery of a toy ECDSA key from biased nonces.

Toy keys only: every key and signature comes from ``oracle`` inside this lab.

Each ECDSA signature (r, s) on hash h with key d and nonce k satisfies
s = k^-1 (h + r d) mod n, so

    k = t d + u (mod n),   t = r s^-1,  u = h s^-1.

If every k is known to be small (0 <= k < B with B = floor(n / 2^L)), d is a "hidden
number" (Boneh and Venkatesan; Nguyen and Shparlinski for ECDSA) and a lattice
finds it. This is the setting of Breitner and Heninger, "Biased Nonce Sense",
IACR ePrint 2019/023.

Construction used here (m signatures, the last one held out for checking):

1. Variant to "small k": ``msb`` uses k as is; ``lsb`` (bottom L bits zero)
   multiplies each relation by 2^-L, so k / 2^L < n / 2^L; ``fixed-window``
   (top L bits equal a known pattern) subtracts the known part.
2. Centering: write k = c + w with w = B/2, so |c| <= B/2. This halves the
   bound, worth about one leaked bit per signature (experiment 4).
3. Eliminate d with the first relation: c_i = a_i c_0 + b_i (mod n),
   a_i = t_i / t_0, b_i = u'_i - a_i u'_0.
4. Lattice rows (dimension m_used + 1): n e_i for i = 1 .. m_used - 1;
   (a_1 .. a_{m-1}, 1, 0); (b_1 .. b_{m-1}, 0, W) with W = B/2 (Kannan's
   embedding). The vector (c_1 .. c_{m-1}, c_0, W) is in the lattice and has
   every entry at most about B/2: when enough bits leak it is the shortest
   vector, and LLL finds it.
5. Read c_0 off any reduced row whose last entry is +/-W, rebuild d, and keep
   it only if it reproduces the held-out signature: k = s^-1 (h + r d) must
   give x(kG) mod n = r.

Learning code only.
"""

from __future__ import annotations

from cipherlab.ec.curve import SECP256K1, Curve, jacobian_scalar_mult
from cipherlab.modmath.arith import modinv

from .lll import lll_int
from .oracle import Sig


def check_with_signature(d: int, sig: Sig, curve: Curve) -> bool:
    n = curve.n
    k = modinv(sig.s, n) * (sig.h + sig.r * d) % n
    return k != 0 and jacobian_scalar_mult(k, curve.generator).x % n == sig.r


def build_lattice(signatures: list[Sig], n: int, leak_bits: int, variant: str = "msb", *,
                  center: bool = True, window: int = 0):
    """Return (basis, t_0, u'_0, w, W) for the HNP lattice described above."""
    B = n >> leak_bits
    ts, us = [], []
    for sg in signatures:
        si = modinv(sg.s, n)
        t, u = sg.r * si % n, sg.h * si % n
        if variant == "lsb":
            inv = modinv(1 << leak_bits, n)
            t, u = t * inv % n, u * inv % n
        elif variant == "fixed-window":
            u = (u - window * B) % n
        elif variant != "msb":
            raise ValueError(f"unknown variant {variant!r}")
        ts.append(t)
        us.append(u)
    w = B // 2 if center else 0
    W = B // 2 if center else B
    up = [(u - w) % n for u in us]
    inv0 = modinv(ts[0], n)
    a = [t * inv0 % n for t in ts[1:]]
    b = [(u - ai * up[0]) % n for u, ai in zip(up[1:], a)]
    M = len(a)
    rows = [[0] * (M + 2) for _ in range(M + 2)]
    for i in range(M):
        rows[i][i] = n
    rows[M] = a + [1, 0]
    rows[M + 1] = b + [0, W]
    return rows, ts[0], up[0], w, W


def recover(signatures: list[Sig], n: int, leak_bits: int, variant: str = "msb", *,
            curve: Curve = SECP256K1, center: bool = True, window: int = 0) -> int | None:
    """Recover the toy key from biased signatures, or return None.

    Uses all but the last signature in the lattice and the last one to check
    the answer; only a key that reproduces it is returned.
    """
    if len(signatures) < 3:
        raise ValueError("need at least three signatures")
    *used, held = signatures
    rows, t0, u0, _w, W = build_lattice(used, n, leak_bits, variant, center=center, window=window)
    M = len(rows) - 2
    inv0 = modinv(t0, n)
    for v in lll_int(rows):
        if abs(v[-1]) != W:
            continue
        c0 = v[M] if v[-1] > 0 else -v[M]
        d = (c0 - u0) * inv0 % n  # c_0 = t_0 d + u'_0
        if d and check_with_signature(d, held, curve):
            return d
    return None
