"""Lab 3 diagrams: small explanatory figures for the README (v0.11.1).

Run from the repo root:

    python3 labs/03-elliptic-curves/diagrams.py

Writes out/diagrams/predictions.json BEFORE drawing anything, then the PNGs
and out/diagrams/results.json. Seed 20261219. Toy keys only (from the seeded
RNG); never a real key. Smooth pictures use the illustration curve
y^2 = x^3 - 3x + 3 over the real numbers, NOT secp256k1. Everything drawn is
computed from the formulas; no result coordinates are typed in by hand.

The pure helpers (no matplotlib) are tested in tests/test_lab03_diagrams.py;
matplotlib is imported only inside the drawing code.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
from pathlib import Path

from cipherlab.ec import ecdsa, schnorr
from cipherlab.ec.curve import SECP256K1, Curve, Point, scalar_mult
from cipherlab.ec.keys import encode_point, keygen
from cipherlab.modmath.arith import modinv

SEED = 20261219
OUT = Path(__file__).resolve().parent / "out" / "diagrams"

# ---------------------------------------------------------------- illustration curve (reals)
A, B = -3.0, 3.0
ILLUS_LABEL = "illustration curve over the reals, not secp256k1"
X_ADD_P, X_ADD_Q = -1.75, 0.55
X_DOUBLE = -1.3030
X_CHAIN_G = -0.6333
XLIM, YLIM = (-2.3, 3.3), (-4.6, 4.6)


def curve_y(x: float, upper: bool = True) -> float:
    v = x**3 + A * x + B
    if v < 0:
        raise ValueError("no real y for this x")
    return math.sqrt(v) if upper else -math.sqrt(v)


def residual(P) -> float:
    x, y = P
    return abs(y * y - (x**3 + A * x + B))


def add_real(P, Q):
    """Chord rule over the reals. Returns (third intersection, P + Q)."""
    (x1, y1), (x2, y2) = P, Q
    m = (y2 - y1) / (x2 - x1)
    x3 = m * m - x1 - x2
    y3 = y1 + m * (x3 - x1)  # on the line: the third intersection
    return (x3, y3), (x3, -y3)


def double_real(P):
    """Tangent rule over the reals. Returns (second intersection, 2P)."""
    x1, y1 = P
    m = (3 * x1 * x1 + A) / (2 * y1)
    x3 = m * m - 2 * x1
    y3 = y1 + m * (x3 - x1)
    return (x3, y3), (x3, -y3)


def illustration_points() -> dict:
    """Every point the smooth figures draw, computed from the formulas."""
    P = (X_ADD_P, curve_y(X_ADD_P, True))
    Q = (X_ADD_Q, curve_y(X_ADD_Q, False))
    third, PQ = add_real(P, Q)
    D = (X_DOUBLE, curve_y(X_DOUBLE, True))
    dthird, D2 = double_real(D)
    chain = [(X_CHAIN_G, curve_y(X_CHAIN_G, True))]
    chain_thirds = []
    for _ in range(3):
        t, nxt = double_real(chain[-1])
        chain_thirds.append(t)
        chain.append(nxt)
    return {"P": P, "Q": Q, "third": third, "P+Q": PQ, "D": D, "D_third": dthird, "2D": D2,
            "chain": chain, "chain_thirds": chain_thirds}


def all_illustration_points(pts: dict) -> list:
    out = [pts[k] for k in ("P", "Q", "third", "P+Q", "D", "D_third", "2D")]
    return out + pts["chain"] + pts["chain_thirds"]


# ---------------------------------------------------------------- toy field p = 17 (y^2 = x^3 + 7)
TOY_P = 17
TOY_G = (1, 5)


def toy_points(p: int = TOY_P) -> list[tuple[int, int]]:
    return [(x, y) for x in range(p) for y in range(p) if (y * y - (x**3 + 7)) % p == 0]


def toy_curve() -> Curve:
    """A Curve object for arithmetic only. n is G's order, found by toy_multiples."""
    return Curve(TOY_P, 0, 7, n=9, h=2, G=TOY_G, name="toy p=17")


def toy_multiples() -> dict[int, tuple[int, int] | None]:
    """k -> k*G for k = 1.. until the point at infinity (None), using cipherlab's own arithmetic."""
    c = toy_curve()
    G = Point(c, *TOY_G)
    out, k = {}, 1
    while True:
        R = scalar_mult(k, G)
        out[k] = None if R.is_infinity else (R.x, R.y)
        if R.is_infinity:
            return out
        k += 1


def double_and_add_count(k: int = 13) -> tuple[int, int]:
    """(doublings, additions) for k*G with cipherlab's left-to-right double-and-add."""
    _, dbl, add = scalar_mult(k, SECP256K1.generator, count=True)
    return dbl, add


def repeated_addition_count(k: int = 13) -> int:
    """Additions needed to reach k*G by adding G one at a time: G + G + ... (k - 1 additions)."""
    c = toy_curve()
    G = Point(c, *TOY_G)
    R, adds = G, 0
    for _ in range(k - 1):
        R = R + G
        adds += 1
    return adds


def key_encoding_sizes(seed: int = SEED) -> dict[str, int]:
    """Byte lengths of a toy public key in SEC1 compressed and uncompressed form (Lab 3's encode_point)."""
    _, Q = keygen(random.Random(seed))
    return {"compressed": len(encode_point(Q, True)), "uncompressed": len(encode_point(Q, False))}


def double_and_add_steps(k: int = 13) -> list[tuple[str, str, int]]:
    """(bit, action, multiple of G after the step) rows for the step table."""
    rows, m = [("1", "start", 1)], 1
    for bit in bin(k)[3:]:
        m *= 2
        if bit == "1":
            m += 1
        rows.append((bit, "double + add" if bit == "1" else "double", m))
    return rows


# ---------------------------------------------------------------- hashes and lessons (secp256k1, toy keys)
TAG_MESSAGE = b"cipherlab lab 3"


def hash_prefixes(msg: bytes = TAG_MESSAGE) -> dict[str, str]:
    """First 16 hex characters: plain SHA-256 and two BIP-340 tagged hashes (computed now)."""
    return {"plain SHA-256": hashlib.sha256(msg).hexdigest()[:16],
            "BIP0340/challenge": schnorr.tagged_hash("BIP0340/challenge", msg).hex()[:16],
            "BIP0340/nonce": schnorr.tagged_hash("BIP0340/nonce", msg).hex()[:16]}


def _z(msg: bytes) -> int:
    return int.from_bytes(hashlib.sha256(msg).digest(), "big")


def run_lessons(seed: int = SEED) -> dict:
    """The existing lesson logic (tests/test_ec_ecdsa.py, tests/test_ec_schnorr.py) on toy keys."""
    rng = random.Random(seed)
    N = SECP256K1.n
    out = {}
    # L1 nonce reuse
    d, _Q = keygen(rng)
    k = rng.randrange(1, N)
    z1, z2 = _z(b"first message"), _z(b"second message")
    r1, s1 = ecdsa.sign(d, z1, k=k, low_s=False)
    r2, s2 = ecdsa.sign(d, z2, k=k, low_s=False)
    k_rec = (z1 - z2) * modinv(s1 - s2, N) % N
    d_rec = (s1 * k_rec - z1) * modinv(r1, N) % N
    out["l1"] = {"same_r": r1 == r2, "k_recovered": k_rec == k, "d_recovered": d_rec == d}
    # L2 malleability
    d, Q = keygen(rng)
    z = _z(b"tx")
    r, s = ecdsa.sign(d, z)
    twin = (r, N - s)
    out["l2"] = {"s_at_or_below_half": s <= N // 2, "twin_above_half": twin[1] > N // 2,
                 "original_verifies": ecdsa.verify(Q, z, (r, s)), "twin_verifies": ecdsa.verify(Q, z, twin),
                 "low_s_accepts_original": ecdsa.verify(Q, z, (r, s), require_low_s=True),
                 "low_s_rejects_twin": not ecdsa.verify(Q, z, twin, require_low_s=True),
                 "s_over_n": s / N, "twin_over_n": twin[1] / N}
    # L3 public-key recovery
    d, Q = keygen(rng)
    z = _z(rng.randbytes(16))
    sig = ecdsa.sign(d, z)
    cands = ecdsa.recover_public_keys(z, sig)
    out["l3"] = {"candidates": len(cands), "real_key_among": Q in cands,
                 "all_candidates_verify": all(ecdsa.verify(P, z, sig) for P in cands),
                 "real_index": cands.index(Q) if Q in cands else None}
    # L5 rogue key
    _, P_victim = keygen(rng)
    x = rng.randrange(1, N)
    G = SECP256K1.generator
    P_attacker = x * G - P_victim
    joint = P_victim + P_attacker
    msg = b"send all the joint funds to the attacker"
    forged = schnorr.sign(x, msg, rng.randbytes(32))
    out["l5"] = {"joint_equals_xG": joint == x * G,
                 "forgery_verifies": schnorr.verify(joint.x.to_bytes(32, "big"), msg, forged)}
    return out


def l4_points() -> dict:
    """An off-curve point (same x as a curve point, wrong y) and an x with no real y."""
    x_on = 1.0
    y_on = curve_y(x_on)
    x_none = next(x / 100 for x in range(-220, -150) if (x / 100) ** 3 + A * x / 100 + B < 0)
    return {"on": (x_on, y_on), "off": (x_on, y_on + 1.2), "x_none": x_none,
            "x_none_rhs": x_none**3 + A * x_none + B}


PREDICTIONS = {
    "illustration_points_residual_below": 1e-9,
    "toy_field_p17_affine_points": 17,
    "toy_G_(1,5)_order_including_infinity": 9,
    "double_and_add_13G": {"doublings": 3, "additions": 2},
    "l1_recovers_d_exactly": True,
    "l2_both_verify_and_low_s_rejects_one": True,
    "l3_real_key_among_at_most_4_candidates": True,
    "l5_forgery_verifies_under_naive_aggregation": True,
    "note": "written before any figure is drawn; toy values recomputed independently before this script was written",
}


# ---------------------------------------------------------------- drawing
CURVE_RED, LINE_BLUE, REFLECT_GREEN = "#a50f2d", "#2f5fb3", "#2a8f3c"
DANGER_FILL, DANGER_EDGE, TEXT2 = "#fde0e0", "#c0392b", "#555555"
FIG = (7, 3.5)
DPI = 110


def _plt():
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update({"font.size": 9, "axes.titlesize": 10, "figure.facecolor": "white",
                         "axes.facecolor": "white", "savefig.facecolor": "white"})
    return plt


def _draw_curve(ax, a=A, b=B, xlim=XLIM):
    import numpy as np

    xs = np.linspace(xlim[0], xlim[1], 2000)
    v = xs**3 + a * xs + b
    m = v >= 0
    ax.plot(xs[m], np.sqrt(v[m]), color=CURVE_RED, lw=1.6)
    ax.plot(xs[m], -np.sqrt(v[m]), color=CURVE_RED, lw=1.6)
    ax.axhline(0, color="#bbbbbb", lw=0.6, zorder=0)


def _frame(ax, title=None, xlim=XLIM, ylim=YLIM):
    ax.set_xlim(*xlim)
    ax.set_ylim(*ylim)
    ax.set_xticks([])
    ax.set_yticks([])
    for s in ax.spines.values():
        s.set_color("#cccccc")
    if title:
        ax.set_title(title)


def _arrow(ax, a, b, color, ls="-"):
    ax.annotate("", xy=b, xytext=a, arrowprops={"arrowstyle": "-|>", "color": color, "lw": 1.4, "ls": ls,
                                                    "shrinkA": 3, "shrinkB": 3, "mutation_scale": 11})


def _dot(ax, P, label, color="black", dx=0.12, dy=0.25, ha="left"):
    ax.plot(*P, "o", color=color, ms=5, zorder=5)
    ax.text(P[0] + dx, P[1] + dy, label, fontsize=9, ha=ha, color=color)


def _footer(fig, text=ILLUS_LABEL):
    fig.text(0.5, 0.015, text, ha="center", fontsize=8, style="italic", color=TEXT2)


def _save(fig, name, files):
    path = OUT / name
    fig.savefig(path, dpi=DPI)
    import matplotlib.pyplot as plt

    plt.close(fig)
    files.append(name)


def _box(ax, xy, w, h, text, fc="#f4f6fb", ec="#9aa7c7", fs=8.5):
    from matplotlib.patches import FancyBboxPatch

    ax.add_patch(FancyBboxPatch(xy, w, h, boxstyle="round,pad=0,rounding_size=0.025", fc=fc, ec=ec, lw=1))
    ax.text(xy[0] + w / 2, xy[1] + h / 2, text, ha="center", va="center", fontsize=fs, wrap=True)


def _flow(ax, steps, y=0.55, h=0.32, gap=0.05, fs=8.5, fc="#f4f6fb", ec="#9aa7c7", margin=0.02):
    n = len(steps)
    w = (1 - 2 * margin - gap * (n - 1)) / n
    for i, s in enumerate(steps):
        x = margin + i * (w + gap)
        _box(ax, (x, y), w, h, s, fc=fc, ec=ec, fs=fs)
        if i < n - 1:
            ax.annotate("", xy=(x + w + gap, y + h / 2), xytext=(x + w, y + h / 2),
                        arrowprops={"arrowstyle": "-|>", "color": LINE_BLUE, "lw": 1.3, "mutation_scale": 10})


def _blank(ax):
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")


def draw_all(pts, toy, steps, counts, prefixes, lessons, l4, naive_adds, enc) -> list[str]:
    plt = _plt()
    files: list[str] = []

    # t1 point addition and doubling
    fig, (a1, a2) = plt.subplots(1, 2, figsize=FIG)
    for ax in (a1, a2):
        _draw_curve(ax)
    P, Q, T, S = pts["P"], pts["Q"], pts["third"], pts["P+Q"]
    _arrow(a1, P, T, LINE_BLUE)
    _arrow(a1, T, S, REFLECT_GREEN, ls="--")
    _dot(a1, P, "P")
    _dot(a1, Q, "Q", dy=-0.55)
    _dot(a1, T, "3rd point", color=LINE_BLUE, dx=0.0, dy=-0.42, ha="right")
    _dot(a1, S, "P + Q", color=REFLECT_GREEN, dx=-0.15, ha="right")
    _frame(a1, "Addition: line through P and Q, then flip")
    D, DT, D2 = pts["D"], pts["D_third"], pts["2D"]
    _arrow(a2, D, DT, LINE_BLUE)
    _arrow(a2, DT, D2, REFLECT_GREEN, ls="--")
    _dot(a2, D, "P")
    _dot(a2, DT, "3rd point", color=LINE_BLUE, dx=0.12, dy=-0.9, ha="left")
    _dot(a2, D2, "2P", color=REFLECT_GREEN, dx=-0.15, dy=-0.1, ha="right")
    _frame(a2, "Doubling: tangent at P, then flip")
    fig.tight_layout(rect=(0, 0.05, 1, 1))
    _footer(fig)
    _save(fig, "t1_point_addition.png", files)

    # t2 double-and-add
    fig, (a1, a2) = plt.subplots(1, 2, figsize=FIG, gridspec_kw={"width_ratios": [1.1, 1]})
    _draw_curve(a1)
    chain, thirds = pts["chain"], pts["chain_thirds"]
    names = ["G", "2G", "4G", "8G"]
    for i in range(3):
        _arrow(a1, chain[i], thirds[i], LINE_BLUE)
        _arrow(a1, thirds[i], chain[i + 1], REFLECT_GREEN, ls="--")
    for i, (p_, nm) in enumerate(zip(chain, names)):
        _dot(a1, p_, nm, dx=0.12, dy=0.3 if p_[1] >= 0 else -0.6)
    _frame(a1, "Doubling chain: G, 2G, 4G, 8G")
    _blank(a2)
    a2.set_title("13 x G, 13 = binary 1101")
    rows = [("bit", "step", "result")] + [(b, act, f"{m}G") for b, act, m in steps]
    for i, row in enumerate(rows):
        y = 0.86 - i * 0.14
        for j, cell in enumerate(row):
            a2.text([0.08, 0.32, 0.78][j], y, cell, fontsize=9.5, ha="left",
                    weight="bold" if i == 0 else "normal")
        if i == 0:
            a2.plot([0.05, 0.95], [y - 0.05, y - 0.05], color="#999999", lw=0.8)
    a2.text(0.05, 0.08, f"{counts[0]} doublings + {counts[1]} additions\ninstead of {naive_adds} additions",
            fontsize=9.5, color=LINE_BLUE)
    fig.tight_layout(rect=(0, 0.05, 1, 1))
    _footer(fig, ILLUS_LABEL + " (left panel)")
    _save(fig, "t2_double_and_add.png", files)

    # t3 secp256k1 shape: reals vs toy field
    fig, (a1, a2) = plt.subplots(1, 2, figsize=FIG)
    _draw_curve(a1, a=0.0, b=7.0, xlim=(-2.2, 3.2))
    _frame(a1, "y^2 = x^3 + 7 over the reals", xlim=(-2.2, 3.2), ylim=(-7, 7))
    xs = [p_[0] for p_ in toy["points"]]
    ys = [p_[1] for p_ in toy["points"]]
    a2.scatter(xs, ys, s=22, color=CURVE_RED, zorder=3)
    a2.set_xlim(-0.8, 16.8)
    a2.set_ylim(-0.8, 16.8)
    a2.set_xticks(range(0, 17, 4))
    a2.set_yticks(range(0, 17, 4))
    a2.grid(True, color="#eeeeee", lw=0.6)
    a2.set_title(f"Same equation mod p = 17: {len(toy['points'])} points")
    fig.tight_layout(rect=(0, 0.07, 1, 1))
    fig.text(0.5, 0.015, "Real secp256k1 uses a 256-bit prime, so it is a cloud of points, not a curve. "
             "Left panel: over the reals, for shape only.", ha="center", fontsize=8, style="italic", color=TEXT2)
    _save(fig, "t3_secp256k1.png", files)

    # t4 keys
    fig, (a1, a2) = plt.subplots(1, 2, figsize=FIG, gridspec_kw={"width_ratios": [1, 1.15]})
    mult = {v: k for k, v in toy["multiples"].items() if v is not None}
    for p_ in toy["points"]:
        k = mult.get(p_)
        a1.plot(*p_, "o", color=CURVE_RED if k else "#bbbbbb", ms=5 if k else 4, zorder=3)
        if k:
            a1.text(p_[0] + 0.35, p_[1] + 0.35, f"{k}", fontsize=8, color=LINE_BLUE)
    a1.set_xlim(-0.8, 16.8)
    a1.set_ylim(-0.8, 16.8)
    a1.set_xticks(range(0, 17, 4))
    a1.set_yticks(range(0, 17, 4))
    a1.grid(True, color="#eeeeee", lw=0.6)
    a1.set_title("Toy group mod 17: label k means k x G")
    _blank(a2)
    _box(a2, (0.02, 0.70), 0.96, 0.22, "private d  ->  public Q = d x G:  easy (double-and-add)", fs=9)
    _box(a2, (0.02, 0.44), 0.96, 0.22, "Q  ->  d:  hard (the discrete-log problem)", fc=DANGER_FILL,
         ec=DANGER_EDGE, fs=9)
    a2.text(0.02, 0.32, "Public key bytes", fontsize=9, weight="bold")
    a2.text(0.02, 0.19, f"compressed:    02/03  +  x            = {enc['compressed']} bytes", fontsize=8.5,
            family="monospace")
    a2.text(0.02, 0.07, f"uncompressed:  04  +  x  +  y         = {enc['uncompressed']} bytes", fontsize=8.5,
            family="monospace")
    fig.tight_layout(rect=(0, 0.06, 1, 1))
    fig.text(0.5, 0.015, "G = (1, 5) on y^2 = x^3 + 7 mod 17. Grey dots are not multiples of this G.",
             ha="center", fontsize=8, style="italic", color=TEXT2)
    _save(fig, "t4_keys.png", files)

    # t5 ECDSA flow
    fig, ax = plt.subplots(figsize=FIG)
    _blank(ax)
    ax.set_title("ECDSA signing (Lab 3's ecdsa.sign)")
    _flow(ax, ["nonce k\n(RFC 6979: from\nkey and message)", "R = k x G\nr = x(R) mod n",
               "s = k^-1 (z + r d)\nmod n", "signature (r, s)\nlow-S: if s > n/2,\nuse n - s"])
    ax.text(0.5, 0.25, "z = message hash, d = private key, n = group order. Anyone checks (r, s) with Q = d x G.",
            ha="center", fontsize=8.5, color=TEXT2)
    fig.tight_layout()
    _save(fig, "t5_ecdsa.png", files)

    # t6 Schnorr flow
    fig, ax = plt.subplots(figsize=FIG)
    _blank(ax)
    ax.set_title("Schnorr signing, BIP-340 (Lab 3's schnorr.sign)")
    _flow(ax, ["P = d x G\n(x-only,\n32 bytes)", "R = k x G", "e = tagged hash\n(R, P, m)",
               "s = k + e d", "signature R.x || s\n(64 bytes)"], fs=8)
    ax.text(0.5, 0.33, "Why it verifies:  s x G = (k + e d) x G = k x G + e x (d x G) = R + e x P",
            ha="center", fontsize=9, color=LINE_BLUE)
    ax.text(0.5, 0.14, "BIP-340's even-y adjustments to d and k are omitted from this picture.",
            ha="center", fontsize=8, style="italic", color=TEXT2)
    fig.tight_layout()
    _save(fig, "t6_schnorr.png", files)

    # t7 tagged hashes
    fig, ax = plt.subplots(figsize=FIG)
    _blank(ax)
    ax.set_title("Tagged hash: SHA256(SHA256(tag) + SHA256(tag) + msg)")
    _flow(ax, ["tag", "SHA256(tag)\nwritten twice", "+ msg\n(+ = join bytes)", "SHA256 of\nthe whole thing"],
          y=0.62, h=0.24)
    ax.text(0.02, 0.47, f'Same message "{TAG_MESSAGE.decode()}", first 16 hex characters:', fontsize=9)
    for i, (k, v) in enumerate(prefixes.items()):
        y = 0.35 - i * 0.12
        ax.text(0.04, y, k if k == "plain SHA-256" else f"tag {k}", fontsize=9)
        ax.text(0.52, y, v, fontsize=9, family="monospace", color=LINE_BLUE)
    ax.text(0.98, 0.02, "computed with hashlib when this figure was made", ha="right", fontsize=7.5,
            style="italic", color=TEXT2)
    fig.tight_layout()
    _save(fig, "t7_tagged_hashes.png", files)

    # l1 nonce reuse
    L = lessons["l1"]
    fig, ax = plt.subplots(figsize=FIG)
    _blank(ax)
    ax.set_title("Lesson 1: one nonce used twice gives away the key")
    _box(ax, (0.02, 0.64), 0.27, 0.22, "sig 1 on message 1\n(r, s1)")
    _box(ax, (0.02, 0.30), 0.27, 0.22, "sig 2 on message 2\n(r, s2)")
    ax.text(0.155, 0.565, "same r: the tell", ha="center", fontsize=8.5, color=DANGER_EDGE)
    _box(ax, (0.37, 0.47), 0.27, 0.22, "subtract:\nk = (z1 - z2) / (s1 - s2)")
    _box(ax, (0.71, 0.47), 0.27, 0.22, "solve:\nd = (s1 k - z1) / r  mod n", fc=DANGER_FILL, ec=DANGER_EDGE)
    for y0 in (0.75, 0.41):
        ax.annotate("", xy=(0.37, 0.58), xytext=(0.29, y0),
                    arrowprops={"arrowstyle": "-|>", "color": LINE_BLUE, "lw": 1.3})
    ax.annotate("", xy=(0.71, 0.58), xytext=(0.64, 0.58), arrowprops={"arrowstyle": "-|>", "color": LINE_BLUE, "lw": 1.3})
    ax.text(0.5, 0.12, f"Seeded toy run: recovered d equals the original d: {L['d_recovered']}",
            ha="center", fontsize=9.5, weight="bold")
    fig.tight_layout()
    _save(fig, "l1_nonce_reuse.png", files)

    # l2 malleability
    L = lessons["l2"]
    fig, ax = plt.subplots(figsize=FIG)
    _blank(ax)
    ax.set_title("Lesson 2: s and n - s both verify; low-S keeps one")
    y0 = 0.62
    ax.plot([0.05, 0.95], [y0, y0], color="black", lw=1.2)
    for xv, lab in ((0.05, "0"), (0.5, "n/2"), (0.95, "n")):
        ax.plot([xv, xv], [y0 - 0.03, y0 + 0.03], color="black", lw=1.2)
        ax.text(xv, y0 - 0.11, lab, ha="center", fontsize=9)
    xs_ = 0.05 + 0.9 * L["s_over_n"]
    xt_ = 0.05 + 0.9 * L["twin_over_n"]
    ax.plot(xs_, y0, "o", color=REFLECT_GREEN, ms=8, zorder=4)
    ax.plot(xt_, y0, "o", color=DANGER_EDGE, ms=8, zorder=4)
    lo_x, hi_x = sorted((xs_, xt_))
    ax.text(lo_x - 0.015, y0 + 0.07, "s (kept)" if lo_x == xs_ else "n - s (rejected by low-S)", ha="right",
            color=REFLECT_GREEN if lo_x == xs_ else DANGER_EDGE, fontsize=9)
    ax.text(hi_x + 0.015, y0 + 0.07, "n - s (rejected by low-S)" if hi_x == xt_ else "s (kept)", ha="left",
            color=DANGER_EDGE if hi_x == xt_ else REFLECT_GREEN, fontsize=9)
    ax.annotate("", xy=(xt_, y0 + 0.17), xytext=(xs_, y0 + 0.17),
                arrowprops={"arrowstyle": "<|-|>", "color": LINE_BLUE, "lw": 1.2, "connectionstyle": "arc3,rad=-0.4"})
    ax.text(0.5, y0 + 0.25, "mirror images around n/2", ha="center", fontsize=8.5, color=LINE_BLUE)
    ax.text(0.5, 0.30, f"Seeded toy run: plain ECDSA accepts s: {L['original_verifies']}, accepts n - s: "
            f"{L['twin_verifies']}", ha="center", fontsize=9)
    ax.text(0.5, 0.18, f"low-S check accepts s: {L['low_s_accepts_original']}, rejects n - s: "
            f"{L['low_s_rejects_twin']}", ha="center", fontsize=9, weight="bold")
    ax.text(0.5, 0.05, "positions of s and n - s are drawn to scale from the run", ha="center", fontsize=7.5,
            style="italic", color=TEXT2)
    fig.tight_layout()
    _save(fig, "l2_malleability.png", files)

    # l3 public-key recovery
    L = lessons["l3"]
    fig, ax = plt.subplots(figsize=FIG)
    _blank(ax)
    ax.set_title("Lesson 3: one signature reveals the public key")
    _box(ax, (0.02, 0.42), 0.16, 0.2, "(r, s, z)")
    n_c = L["candidates"]
    for i in range(n_c):
        y = 0.80 - i * (0.62 / max(n_c - 1, 1)) - 0.06
        real = i == L["real_index"]
        _box(ax, (0.30, y), 0.22, 0.13, f"candidate R{i + 1}")
        _box(ax, (0.66, y), 0.32, 0.13, f"Q{i + 1}" + ("  (the real key)" if real else ""),
             fc="#e3f3e6" if real else "#f4f6fb", ec=REFLECT_GREEN if real else "#9aa7c7")
        ax.annotate("", xy=(0.30, y + 0.065), xytext=(0.18, 0.52), arrowprops={"arrowstyle": "-|>", "color": LINE_BLUE})
        ax.annotate("", xy=(0.66, y + 0.065), xytext=(0.52, y + 0.065), arrowprops={"arrowstyle": "-|>", "color": LINE_BLUE})
    ax.text(0.5, 0.0, f"Seeded toy run: {n_c} candidates (at most 4); real key among candidates: "
            f"{L['real_key_among']}", ha="center", fontsize=9, weight="bold")
    fig.tight_layout()
    _save(fig, "l3_pubkey_recovery.png", files)

    # l4 invalid points
    fig, ax = plt.subplots(figsize=FIG)
    _draw_curve(ax)
    on, off, xn = l4["on"], l4["off"], l4["x_none"]
    _dot(ax, on, "on the curve: accepted", color=REFLECT_GREEN, dx=0.12, dy=-0.5)
    ax.plot(*off, "x", color=DANGER_EDGE, ms=10, mew=2.5, zorder=5)
    ax.text(off[0] + 0.15, off[1], "off the curve: rejected", color=DANGER_EDGE, fontsize=9, va="center")
    ax.axvline(xn, color=DANGER_EDGE, ls=":", lw=1.4)
    ax.text(xn + 0.08, 3.6, f"x = {xn:.2f}: x^3 - 3x + 3 < 0,\nno y exists: rejected", color=DANGER_EDGE,
            fontsize=9)
    _frame(ax, "Lesson 4: always check received points")
    fig.tight_layout(rect=(0, 0.05, 1, 1))
    _footer(fig)
    _save(fig, "l4_invalid_points.png", files)

    # l5 rogue key
    L = lessons["l5"]
    fig, ax = plt.subplots(figsize=FIG)
    _blank(ax)
    ax.set_title("Lesson 5: rogue-key attack on naive key adding")
    _flow(ax, ["victim announces\nP_v", "attacker announces\nP_a = x G - P_v", "naive joint key\nP_v + P_a = x G",
               "only the attacker\nknows x: signs alone"], y=0.58, h=0.28, fs=8)
    ax.text(0.5, 0.40, f"Seeded toy run: forged joint signature verifies under naive aggregation: "
            f"{L['forgery_verifies']}", ha="center", fontsize=9, weight="bold")
    _box(ax, (0.12, 0.06), 0.76, 0.2, "Fix: MuSig2 (BIP-327) weights each key by a hash of all keys,\n"
         "so nobody can cancel anyone out. Not implemented in this lab.", fc="#e3f3e6", ec=REFLECT_GREEN, fs=8.5)
    fig.tight_layout()
    _save(fig, "l5_rogue_key.png", files)
    return files


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "predictions.json").write_text(json.dumps(PREDICTIONS, indent=2) + "\n")
    pts = illustration_points()
    resid = max(residual(p) for p in all_illustration_points(pts))
    in_frame = all(XLIM[0] <= x <= XLIM[1] and abs(y) < YLIM[1] for x, y in all_illustration_points(pts))
    toy_pts = toy_points()
    mults = toy_multiples()
    order = max(mults)  # k with k*G = infinity
    steps = double_and_add_steps(13)
    counts = double_and_add_count(13)
    naive_adds = repeated_addition_count(13)
    enc = key_encoding_sizes(SEED)
    prefixes = hash_prefixes()
    lessons = run_lessons(SEED)
    l4 = l4_points()
    toy = {"points": toy_pts, "multiples": mults}
    files = draw_all(pts, toy, steps, counts, prefixes, lessons, l4, naive_adds, enc)

    from PIL import Image  # pillow ships with matplotlib

    sizes = {}
    for f in files:
        with Image.open(OUT / f) as im:
            sizes[f] = {"pixels": list(im.size), "bytes": (OUT / f).stat().st_size}
    l2 = lessons["l2"]
    results = {
        "seed": SEED,
        "illustration_points_max_residual": resid,
        "illustration_points_residual_below_1e-9": resid < 1e-9,
        "illustration_points_in_frame": in_frame,
        "toy_field_p17_affine_points": len(toy_pts),
        "toy_G_(1,5)_order_including_infinity": order,
        "double_and_add_13G": {"doublings": counts[0], "additions": counts[1]},
        "repeated_addition_13G_additions": naive_adds,
        "key_encoding_bytes": enc,
        "double_and_add_13G_steps": [{"bit": b, "step": s, "multiple": m} for b, s, m in steps],
        "l1_recovers_d_exactly": lessons["l1"]["d_recovered"],
        "l1_detail": lessons["l1"],
        "l2_both_verify_and_low_s_rejects_one": bool(l2["original_verifies"] and l2["twin_verifies"]
                                                     and l2["low_s_accepts_original"] and l2["low_s_rejects_twin"]),
        "l2_detail": {k: v for k, v in l2.items() if not k.endswith("_over_n")},
        "l3_real_key_among_at_most_4_candidates": bool(lessons["l3"]["real_key_among"]
                                                       and lessons["l3"]["candidates"] <= 4),
        "l3_detail": lessons["l3"],
        "l4_x_with_no_y": round(l4["x_none"], 2),
        "l5_forgery_verifies_under_naive_aggregation": lessons["l5"]["forgery_verifies"],
        "l5_detail": lessons["l5"],
        "t7_hash_message": TAG_MESSAGE.decode(),
        "t7_hash_prefixes": prefixes,
        "files": sizes,
    }
    (OUT / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    for k, v in results.items():
        if k not in ("files", "double_and_add_13G_steps"):
            print(f"{k}: {v}")
    for f, s in sizes.items():
        print(f"  {f}: {s['pixels'][0]} x {s['pixels'][1]} px, {s['bytes'] / 1024:.1f} KB")


if __name__ == "__main__":
    main()
