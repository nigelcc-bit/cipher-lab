"""Lab 10 experiments: the biased-nonce threshold, margin above it, LLL cost,
centering, and the RFC 6979 control.

TOY KEYS ONLY. Every private key, nonce and signature is generated here with
a fixed seed; nothing reads a real key, signature, address or chain data.

Run from the repo root:

    python3 labs/10-hnp-lattice/experiments.py

Writes out/predictions.json BEFORE any experiment runs, then CSVs, PNGs and
out/results.json to labs/10-hnp-lattice/out/.

Most runs use a prime-order toy curve with a 32-bit group order (Lab 4's
``make_prime_order_curve``): pure-Python LLL on 256-bit lattices takes about a
minute per attack at 40 signatures, so full-size secp256k1 runs are limited
to the 8-bit leak (experiments 1 and 5). Thresholds are compared through
signatures x leaked bits / log2(n), which does not depend on the order size.
"""

from __future__ import annotations

import csv
import itertools
import json
import math
import random
import time
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from cipherlab.ec.curve import SECP256K1
from cipherlab.ec.toycurves import make_prime_order_curve
from cipherlab.lattice.costs import (
    gap_bits,
    gh_min_signatures,
    hnp_min_signatures,
)
from cipherlab.lattice.hnp import build_lattice, recover
from cipherlab.lattice.lll import lll, lll_int
from cipherlab.lattice.oracle import biased_signatures, clean_signatures

SEED = 20261214
OUT = Path(__file__).resolve().parent / "out"
TOY_BITS = 32

# signature counts (total: lattice signatures plus one held out to check the key)
GRID = {8: [4, 5, 6, 7, 8, 10, 12], 4: [7, 8, 9, 10, 11, 12, 14, 16, 20],
        3: [10, 12, 14, 16, 18, 20, 24, 28], 2: [16, 20, 24, 28, 32, 40, 50, 64], 1: [30, 46, 60, 90]}
GRID_UNCENTRED = {8: [5, 6, 7, 8, 10, 12], 4: [10, 12, 14, 16, 18, 20, 24],
                  3: [16, 20, 24, 28, 32, 40], 2: [30, 46, 60, 90]}
TRIALS = {8: 40, 4: 40, 3: 40, 2: 40, 1: 20}
TRIALS_UNCENTRED = {8: 40, 4: 40, 3: 40, 2: 20}
RATIO_BINS = [0.5, 0.8, 1.0, 1.15, 1.3, 1.5, 2.0, 3.0, 10.0]
SECP_RUNS = [37, 41]  # signatures, 8-bit leak, one toy key each
TIME_DIMS_TOY = [10, 20, 30, 40, 60, 80, 100, 120]
TIME_DIMS_256 = [8, 12, 16, 20, 24, 28]
TIME_DIMS_FRACTION = [8, 12, 16, 20]

BLUE, ORANGE, AQUA, YELLOW, TEXT2 = "#257de0", "#f47230", "#00b894", "#f2a600", "#666666"
PURPLE = "#8e5ccf"
LCOL = {8: BLUE, 4: AQUA, 3: YELLOW, 2: ORANGE, 1: PURPLE}


def predictions(log2n: float) -> dict:
    return {
        "toy_curve_log2_n": round(log2n, 3),
        "threshold": {
            "rule": "signatures needed about log2(n) / leak_bits x 1.3 (the task's rule)",
            "rule_toy": {str(L): hnp_min_signatures(L, 1.3, log2n) for L in GRID},
            "rule_secp256k1": {str(L): hnp_min_signatures(L, 1.3, 256) for L in GRID},
            "gaussian_heuristic": "m (L - 0.2547) > log2(n) + 1.25 with m lattice signatures (centred); "
                                  "LLL needs more than this; L = 1 never reaches a large gap (at most "
                                  "0.745 bits), so expect little or no recovery at one bit",
            "gaussian_heuristic_toy": {str(L): gh_min_signatures(L, log2n) for L in GRID},
            "gaussian_heuristic_secp256k1": {str(L): gh_min_signatures(L, 256) for L in GRID},
            "pilot_before_this_script": "pure-Python LLL, random HNP instances: 2-bit leak at ratio 1.25 on a "
                                        "64-bit order failed 3 of 3; 1-bit leak failed on 24-bit orders up to "
                                        "90 signatures (0 of 10) and succeeded 2 to 5 of 10 on a 16-bit order; "
                                        "secp256k1 8-bit leak: 36 signatures failed 3 of 3, 40 succeeded 3 of 3",
        },
        "margin": "success rises sharply near ratio m L / log2(n) of 1 to 1.3 and is near-certain by about 1.5 "
                  "(the task's prediction); the Gaussian heuristic adds that small leaks need a larger ratio and "
                  "1-bit leaks may not succeed at all with LLL",
        "lll_cost": "no sharp prediction; roughly cubic to quartic in dimension (the task's expectation)",
        "centering": "centering saves about one bit: the uncentred threshold at L bits is close to the centred "
                     "threshold at L - 1 bits",
        "centering_gh_toy": {str(L): gh_min_signatures(L, log2n, centred=False) for L in GRID_UNCENTRED},
        "rfc6979_control": {"success_rate": 0},
        "lll_quality_diagnostic": "added after the first run (2-bit leaks stalled near 0.55-0.73): no prediction; "
                                  "checks whether failures leave the key vector shorter than all LLL output",
    }


def write_csv(name, header, rows):
    with open(OUT / name, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


def style(ax):
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    ax.grid(True, color="#e6e6e6", linewidth=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(colors=TEXT2)


def sig(x: float) -> float:
    return float(f"{x:.4g}")


def wilson(s: int, n: int, z: float = 1.959964):
    if n == 0:
        return 0.0, 1.0
    p = s / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def crossing(ms, rates, level):
    """First signature count where the success curve reaches ``level`` (linear interpolation)."""
    for i, (m, r) in enumerate(zip(ms, rates)):
        if r >= level:
            if i == 0:
                return float(m)
            m0, r0 = ms[i - 1], rates[i - 1]
            return float(m0 + (level - r0) * (m - m0) / (r - r0))
    return None


def sweep(curve, rng, grid, trials, centred=True, label=""):
    n = curve.n
    log2n = math.log2(n)
    out, rows = {}, []
    for L, ms in grid.items():
        cells = []
        for m in ms:
            ok, secs = 0, 0.0
            for _ in range(trials[L]):
                d = rng.randrange(1, n)
                sigs = biased_signatures(d, m, L, rng, "msb-zero", curve=curve)
                t = time.time()
                ok += recover(sigs, n, L, curve=curve, center=centred) == d
                secs += time.time() - t
            lo, hi = wilson(ok, trials[L])
            cell = {"signatures": m, "recovered": ok, "trials": trials[L], "rate": sig(ok / trials[L]),
                    "ci95": [sig(lo), sig(hi)], "ratio": sig(m * L / log2n),
                    "gap_bits": sig(gap_bits(L, m - 1, log2n, centred)), "mean_seconds": sig(secs / trials[L])}
            cells.append(cell)
            rows.append([L, m, ok, trials[L], cell["rate"], cell["ci95"][0], cell["ci95"][1], cell["ratio"]])
        rates = [c["rate"] for c in cells]
        m10, m50, m90 = (crossing(ms, rates, q) for q in (0.1, 0.5, 0.9))
        out[str(L)] = {"cells": cells, "m10": m10, "m50": m50, "m90": m90,
                       "sharpness_m90_over_m10": sig(m90 / m10) if m10 and m90 else None,
                       "ratio_at_m50": sig(m50 * L / log2n) if m50 else None}
        print(f"    {label}L={L}: " + ", ".join(f"{c['signatures']}:{c['recovered']}/{c['trials']}" for c in cells)
              + f"  m50={m50}", flush=True)
    return out, rows


def exp_threshold(curve, rng):
    print("[1] threshold (toy curve, centred)")
    out, rows = sweep(curve, rng, GRID, TRIALS)
    write_csv("threshold.csv", ["leak_bits", "signatures", "recovered", "trials", "rate", "ci_lo", "ci_hi", "ratio"],
              rows)
    print("[1b] secp256k1, 8-bit leak (toy keys)")
    secp = {}
    for m in SECP_RUNS:
        r = random.Random(SEED + m)
        d = r.randrange(1, SECP256K1.n)
        sigs = biased_signatures(d, m, 8, r, "msb-zero")
        t = time.time()
        got = recover(sigs, SECP256K1.n, 8)
        secp[str(m)] = {"recovered": got == d, "seconds": round(time.time() - t, 1), "dimension": m,
                        "ratio": sig(m * 8 / 256), "gap_bits": sig(gap_bits(8, m - 1, 256))}
        print(f"    {m} signatures: {secp[str(m)]}", flush=True)
    out["secp256k1_8bit"] = secp
    fig, ax = plt.subplots(figsize=(7.5, 4.5))
    for L in GRID:
        cells = out[str(L)]["cells"]
        xs = [c["signatures"] for c in cells]
        ys = [c["rate"] for c in cells]
        lo = [c["rate"] - c["ci95"][0] for c in cells]
        hi = [c["ci95"][1] - c["rate"] for c in cells]
        ax.errorbar(xs, ys, yerr=[lo, hi], color=LCOL[L], marker="o", ms=4, capsize=2, label=f"{L} bit{'s' * (L > 1)}")
    ax.set_xscale("log")
    ax.set_xlabel("signatures (log scale)")
    ax.set_ylabel("share of toy keys recovered (95% CI)")
    ax.set_title(f"Biased-nonce threshold on a {TOY_BITS}-bit toy curve: more leaked bits, fewer signatures",
                 fontsize=10)
    style(ax)
    ax.legend(frameon=False, fontsize=8, title="leaked bits", title_fontsize=8)
    fig.tight_layout()
    fig.savefig(OUT / "threshold.png", dpi=150)
    plt.close(fig)
    return out


def exp_margin(threshold: dict) -> dict:
    print("[2] margin above threshold (pooled)")
    out = {}
    for name, keep in (("all_leaks", lambda L: True), ("leaks_2_to_8", lambda L: L >= 2)):
        bins = []
        for lo_b, hi_b in itertools.pairwise(RATIO_BINS):
            s = t = 0
            for L in GRID:
                if not keep(L):
                    continue
                for c in threshold[str(L)]["cells"]:
                    if lo_b <= c["ratio"] < hi_b:
                        s += c["recovered"]
                        t += c["trials"]
            if t:
                a, b = wilson(s, t)
                bins.append({"ratio_bin": [lo_b, hi_b], "recovered": s, "trials": t, "rate": sig(s / t),
                             "ci95": [sig(a), sig(b)]})
        out[name] = bins
        print(f"    {name}: " + ", ".join(f"[{b['ratio_bin'][0]},{b['ratio_bin'][1]}): {b['rate']}" for b in bins))
    fig, ax = plt.subplots(figsize=(7, 4.2))
    for name, col, lab in (("all_leaks", ORANGE, "all leak sizes (1-8 bits)"), ("leaks_2_to_8", BLUE, "2-8 bits")):
        bins = out[name]
        xs = [(b["ratio_bin"][0] + min(b["ratio_bin"][1], 4)) / 2 for b in bins]
        ys = [b["rate"] for b in bins]
        err = [[b["rate"] - b["ci95"][0] for b in bins], [b["ci95"][1] - b["rate"] for b in bins]]
        ax.errorbar(xs, ys, yerr=err, color=col, marker="o", ms=4, capsize=2, label=lab)
    ax.axvline(1.0, color=TEXT2, linestyle="--", linewidth=1)
    ax.set_xlabel("signatures x leaked bits / log2(n)")
    ax.set_ylabel("share recovered (95% CI)")
    ax.set_title("Recovery against the information ratio (toy curve, pooled)", fontsize=10)
    style(ax)
    ax.legend(frameon=False, fontsize=8)
    fig.tight_layout()
    fig.savefig(OUT / "margin.png", dpi=150)
    plt.close(fig)
    return out


def _random_hnp_lattice(n, m, L, rng):
    from cipherlab.lattice.oracle import Sig

    B = n >> L
    d = rng.randrange(1, n)
    sigs = []
    for _ in range(m):
        k = rng.randrange(1, B)
        r = rng.randrange(1, n)  # stand-in for x(kG); timing does not depend on it
        h = rng.randrange(1, n)
        s = pow(k, -1, n) * (h + r * d) % n
        sigs.append(Sig(r, s, h))
    return build_lattice(sigs, n, L)[0]


def fit(dims, secs):
    x, y = np.log(dims), np.log(secs)
    b, a = np.polyfit(x, y, 1)
    return float(b), float(math.exp(a))


def exp_lll_cost(curve, rng, secp_runs) -> dict:
    print("[3] LLL cost")
    out = {}
    for name, n, dims, fn in (("integer_toy32", curve.n, TIME_DIMS_TOY, lll_int),
                              ("integer_secp256k1", SECP256K1.n, TIME_DIMS_256, lll_int),
                              ("fraction_toy32", curve.n, TIME_DIMS_FRACTION, lll)):
        secs = []
        for dim in dims:
            rows = _random_hnp_lattice(n, dim - 1, 4, rng)  # dimension = signatures in lattice + 1
            t = time.time()
            fn(rows)
            secs.append(time.time() - t)
        b, a = fit(dims, secs)
        out[name] = {"dims": dims, "seconds": [sig(s) for s in secs], "slope": sig(b), "a": a}
        print(f"    {name}: slope {b:.2f}; " + ", ".join(f"{d}:{s:.3g}s" for d, s in zip(dims, secs)), flush=True)
    out["secp256k1_attacks"] = {k: v["seconds"] for k, v in secp_runs.items()}
    ratio = [out["fraction_toy32"]["seconds"][i] / out["integer_toy32"]["seconds"][TIME_DIMS_TOY.index(d)]
             for i, d in enumerate(TIME_DIMS_FRACTION) if d in TIME_DIMS_TOY]
    out["fraction_over_integer_at_shared_dims"] = [sig(r) for r in ratio]
    fig, ax = plt.subplots(figsize=(7, 4.2))
    for name, col, lab in (("integer_toy32", BLUE, "integer LLL, 32-bit order"),
                           ("integer_secp256k1", ORANGE, "integer LLL, secp256k1 order"),
                           ("fraction_toy32", AQUA, "Fraction LLL, 32-bit order")):
        d = out[name]
        ax.plot(d["dims"], d["seconds"], "o-", color=col, label=f"{lab}: slope {d['slope']:.2f}")
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("lattice dimension (log)")
    ax.set_ylabel("seconds (log)")
    ax.set_title("Pure-Python LLL time against dimension (one run each, this machine)", fontsize=10)
    style(ax)
    ax.legend(frameon=False, fontsize=8)
    fig.tight_layout()
    fig.savefig(OUT / "lll_cost.png", dpi=150)
    plt.close(fig)
    return out


def exp_centering(curve, rng, centred: dict) -> dict:
    print("[4] centering")
    unc, rows = sweep(curve, rng, GRID_UNCENTRED, TRIALS_UNCENTRED, centred=False, label="uncentred ")
    write_csv("uncentred.csv", ["leak_bits", "signatures", "recovered", "trials", "rate", "ci_lo", "ci_hi", "ratio"],
              rows)
    comp = {}
    for L in GRID_UNCENTRED:
        c50, u50 = centred[str(L)]["m50"], unc[str(L)]["m50"]
        prev = centred[str(L - 1)]["m50"] if str(L - 1) in centred else None
        comp[str(L)] = {"centred_m50": sig(c50) if c50 else None, "uncentred_m50": sig(u50) if u50 else None,
                        "uncentred_over_centred": sig(u50 / c50) if c50 and u50 else None,
                        "centred_m50_one_bit_less": sig(prev) if prev else None}
    print(f"    {comp}")
    fig, axes = plt.subplots(1, len(GRID_UNCENTRED), figsize=(12, 3.6), sharey=True)
    for ax, L in zip(axes, sorted(GRID_UNCENTRED, reverse=True)):
        for data, col, lab in ((centred, BLUE, "centred"), (unc, ORANGE, "not centred")):
            cells = data[str(L)]["cells"]
            ax.plot([c["signatures"] for c in cells], [c["rate"] for c in cells], "o-", color=col, ms=4, label=lab)
        ax.set_title(f"{L} leaked bits", fontsize=9)
        ax.set_xlabel("signatures")
        style(ax)
    axes[0].set_ylabel("share recovered")
    axes[0].legend(frameon=False, fontsize=8)
    fig.suptitle("Centering the nonce range: same leak, fewer signatures", fontsize=10)
    fig.tight_layout()
    fig.savefig(OUT / "centering.png", dpi=150)
    plt.close(fig)
    return {"uncentred": unc, "comparison": comp}


def exp_control(curve, rng) -> dict:
    print("[5] RFC 6979 control")
    n = curve.n
    total = ok = 0
    per = {}
    for L, ms in GRID.items():
        hits = 0
        for m in ms:
            d = rng.randrange(1, n)
            hits += recover(clean_signatures(d, m, curve=curve), n, L, curve=curve) == d
            total += 1
        per[str(L)] = {"attacks": len(ms), "recovered": hits}
        ok += hits
    r = random.Random(SEED + 999)
    d = r.randrange(1, SECP256K1.n)
    t = time.time()
    secp = recover(clean_signatures(d, 41), SECP256K1.n, 8) == d
    out = {"toy": per, "toy_total": total, "toy_recovered": ok,
           "secp256k1_41_signatures_8bit_attack": {"recovered": secp, "seconds": round(time.time() - t, 1)},
           "toy_ci95": [sig(x) for x in wilson(ok, total)]}
    print(f"    {out}")
    return out


def exp_lll_quality(curve) -> dict:
    """Added after the first run, in which 2-bit leaks stalled near 0.55-0.73 however many signatures were
    used: for failed 2-bit attacks, is the hidden-key vector shorter than everything LLL returned (an LLL
    quality limit) or did LLL find something shorter (the key vector is not the shortest)?"""
    print("[6] diagnostic: why 2-bit attacks fail (added after the first run)")
    from cipherlab.modmath.arith import modinv

    rng = random.Random(SEED + 7)
    n = curve.n
    out = {}
    for m in (24, 40, 64):
        ok = key_shortest = other_shorter = 0
        for _ in range(15):
            d = rng.randrange(1, n)
            sigs = biased_signatures(d, m, 2, rng, curve=curve)
            used = sigs[:-1]
            rows, _t0, _u0, w, W = build_lattice(used, n, 2)
            ks = [modinv(sg.s, n) * (sg.h + sg.r * d) % n for sg in used]
            target = [k - w for k in ks[1:]] + [ks[0] - w, W]
            tn = sum(x * x for x in target)
            best = min(sum(x * x for x in v) for v in lll_int(rows))
            if recover(sigs, n, 2, curve=curve) == d:
                ok += 1
            elif best < tn:
                other_shorter += 1
            else:
                key_shortest += 1
        out[str(m)] = {"attacks": 15, "recovered": ok, "failed_key_vector_shorter_than_all_lll_output": key_shortest,
                       "failed_lll_found_shorter_vector": other_shorter}
        print(f"    {m} signatures: {out[str(m)]}", flush=True)
    return out


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    rng = random.Random(SEED)
    curve = make_prime_order_curve(TOY_BITS, rng)
    (OUT / "predictions.json").write_text(json.dumps(predictions(math.log2(curve.n)), indent=2) + "\n")
    t0 = time.time()
    results = {"seed": SEED, "toy_curve": {"p": curve.p, "b": curve.b, "n": curve.n,
                                           "log2_n": sig(math.log2(curve.n))}}
    results["threshold"] = exp_threshold(curve, rng)
    results["margin"] = exp_margin(results["threshold"])
    results["lll_cost"] = exp_lll_cost(curve, rng, results["threshold"]["secp256k1_8bit"])
    results["centering"] = exp_centering(curve, rng, results["threshold"])
    results["rfc6979_control"] = exp_control(curve, rng)
    results["lll_quality_diagnostic"] = exp_lll_quality(curve)
    results["runtime_seconds"] = round(time.time() - t0, 1)
    (OUT / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    print(f"\nDone in {results['runtime_seconds']} s. Outputs in {OUT}")


if __name__ == "__main__":
    main()
