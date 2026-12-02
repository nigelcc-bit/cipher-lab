"""Lab 4 experiments: generic ECDLP attacks on secp256k1-shaped toy curves.

Run from the repo root:

    python3 labs/04-small-curves/experiments.py

Writes out/predictions.json BEFORE any experiment runs, then CSVs, PNGs and
out/results.json to labs/04-small-curves/out/. Every trial has its own fixed
seed (SEED, experiment, size, trial number), so results do not depend on how
trials are spread across the worker processes.
"""

from __future__ import annotations

import csv
import json
import math
import os
import random
import statistics
import time
from multiprocessing import Pool
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

from cipherlab.ec import ecdlp  # noqa: E402
from cipherlab.ec.curve import SECP256K1, jacobian_scalar_mult  # noqa: E402
from cipherlab.ec.toycurves import (  # noqa: E402
    _random_j0_prime,
    curve_with_order,
    j0_orders,
    make_prime_order_curve,
)
from cipherlab.modmath.factor import factorize  # noqa: E402

SEED = 20261203
OUT = Path(__file__).resolve().parent / "out"
WORKERS = min(4, os.cpu_count() or 1)

BRUTE_BITS = list(range(12, 25, 2))
BRUTE_TRIALS = 12
BSGS_BITS = list(range(16, 41, 4))
BSGS_TRIALS = 20
RHO_BITS = list(range(16, 41, 4))
RHO_TRIALS = 60
PH_CURVE_BITS = 40
PH_SCANS = 1500  # random 40-bit j=0 primes scanned; their six orders are factored
PH_BUCKETS = [12, 16, 20, 24, 28, 32]  # bit length of the largest prime factor
PH_PER_BUCKET = 8
TWIST_RHO_WORK = 1 << 23  # rho budget per composite cofactor of secp256k1's twist orders
TWIST_FEASIBLE_BITS = 40  # prime factors up to 2^40 count as "solvable by BSGS" in the leak estimate
ASSUMED_OPS_PER_SECOND = 1e12  # illustrative assumption, not a benchmark

PREDICTIONS = {
    "brute_force": "work ~ n/2 group operations: slope of log2(mean work) on log2(n) = 1.0",
    "bsgs": "time ~ 1.5 sqrt(n) and memory (table) ~ sqrt(n): slope 0.5 for both",
    "rho": "rho length (distinct points before the first repeat) ~ sqrt(pi n / 2) = 1.2533 sqrt(n): "
           "slope 0.5, pooled mean of rho_length / sqrt(n) = 1.2533 for an ideal random walk; "
           "r-adding walks are typically a little worse than ideal",
    "negation": "rho on classes {P, -P} needs about sqrt(2) = 1.414 times fewer steps than plain rho",
    "pohlig_hellman": "work scales with sqrt(largest prime factor q): slope of log2(work) on log2(q) = 0.5",
    "invalid_curve": "with no on-curve check, small factors of the other five j=0 orders leak d modulo "
                     "their product; on a toy curve that should be enough to recover all of d",
}

BLUE, ORANGE, AQUA, YELLOW, TEXT2 = "#257de0", "#f47230", "#00b894", "#f2a600", "#666666"


# ---------- helpers ----------


def rng_for(*parts) -> random.Random:
    return random.Random("/".join(str(p) for p in (SEED, *parts)))


def t_quantile(p: float, df: int) -> float:
    c = math.exp(math.lgamma((df + 1) / 2) - math.lgamma(df / 2)) / math.sqrt(df * math.pi)
    xs = np.linspace(0.0, 60.0, 600_001)
    pdf = c * (1 + xs**2 / df) ** (-(df + 1) / 2)
    cdf = 0.5 + np.concatenate([[0.0], np.cumsum((pdf[1:] + pdf[:-1]) / 2 * np.diff(xs))])
    return float(np.interp(p, cdf, xs))


def ols(x, y) -> dict:
    x, y = np.asarray(x, float), np.asarray(y, float)
    n = len(x)
    xm = x - x.mean()
    slope = float((xm * (y - y.mean())).sum() / (xm**2).sum())
    intercept = float(y.mean() - slope * x.mean())
    resid = y - (intercept + slope * x)
    se = math.sqrt(float((resid**2).sum()) / (n - 2) / float((xm**2).sum()))
    t = t_quantile(0.975, n - 2)
    return {"slope": round(slope, 4), "intercept": round(intercept, 3), "df": n - 2,
            "ci_lo": round(slope - t * se, 4), "ci_hi": round(slope + t * se, 4)}


def mean_ci(v) -> dict:
    v = np.asarray(v, float)
    m, se = float(v.mean()), float(v.std(ddof=1) / math.sqrt(len(v)))
    return {"mean": round(m, 4), "ci_lo": round(m - 1.96 * se, 4), "ci_hi": round(m + 1.96 * se, 4), "n": len(v)}


def size_fit(rows, size_key, value_key):
    """OLS of log2(mean value) on mean log2(n), per nominal size."""
    by: dict[int, list] = {}
    for r in rows:
        by.setdefault(r[size_key], []).append(r)
    xs, ys = [], []
    for k in sorted(by):
        xs.append(statistics.fmean(r["log2n"] for r in by[k]))
        ys.append(math.log2(statistics.fmean(r[value_key] for r in by[k])))
    return ols(xs, ys), xs, ys


def write_csv(name, rows):
    if not rows:
        return
    with open(OUT / name, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def style(ax):
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    ax.grid(True, color="#e6e6e6", linewidth=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(colors=TEXT2)


# ---------- worker tasks ----------


def _curve_and_target(kind, bits, t):
    rng = rng_for(kind, bits, t)
    c = make_prime_order_curve(bits, rng)
    d = rng.randrange(1, c.n)
    return rng, c, d, jacobian_scalar_mult(d, c.generator)


def task_brute(args):
    bits, t = args
    _, c, d, Q = _curve_and_target("brute", bits, t)
    got, work, _ = ecdlp.brute_force(c.generator, Q, c.n)
    assert got == d
    return {"bits": bits, "trial": t, "log2n": round(math.log2(c.n), 4), "work": work}


def task_bsgs(args):
    bits, t = args
    _, c, d, Q = _curve_and_target("bsgs", bits, t)
    got, work, table = ecdlp.bsgs(c.generator, Q, c.n)
    assert got == d
    return {"bits": bits, "trial": t, "log2n": round(math.log2(c.n), 4), "work": work, "table": table}


def task_rho(args):
    bits, t = args
    rng, c, d, Q = _curve_and_target("rho", bits, t)
    st: dict = {}
    got, work, restarts = ecdlp.pollard_rho(c.generator, Q, c.n, rng, stats=st, measure_rho_length=True)
    assert got == d
    st2: dict = {}
    got2, work2, restarts2 = ecdlp.pollard_rho_negation(c.generator, Q, c.n, rng, stats=st2)
    assert got2 == d
    sq = math.sqrt(c.n)
    return {"bits": bits, "trial": t, "log2n": round(math.log2(c.n), 4),
            "rho_length": st["rho_length"], "brent_work": work, "restarts": restarts,
            "neg_work": work2, "neg_restarts": restarts2,
            "fruitless_2": st2["fruitless_2"], "fruitless_long": st2["fruitless_long"],
            "rho_length_per_sqrt": st["rho_length"] / sq, "brent_per_sqrt": work / sq, "neg_per_sqrt": work2 / sq}


def task_ph_scan(i):
    rng = rng_for("phscan", i)
    p = _random_j0_prime(PH_CURVE_BITS, rng)
    out = []
    for N in sorted(set(j0_orders(p))):
        f, rest = factorize(N, rng, trial_bound=1 << 12, rho_max_work=1 << 18)
        if not rest:
            out.append((p, N, f, max(f).bit_length()))
    return out


def task_ph(args):
    p, N, f, k = args
    rng = rng_for("ph", p, N)
    c, nf = curve_with_order(p, N, f, rng, name="toy-j0-ph")
    d = rng.randrange(c.n)
    got, work, parts = ecdlp.pohlig_hellman(c.generator, jacobian_scalar_mult(d, c.generator), nf)
    assert got == d
    q = max(nf)
    return {"p": p, "log2n": round(math.log2(c.n), 4), "largest_q": q, "log2q": round(math.log2(q), 4),
            "bucket": k, "work": work, "bsgs_work": sum(pt[3] for pt in parts),
            "largest_q_bsgs_work": next(pt[3] for pt in parts if pt[0] == q)}


def task_twist(N):
    f, rest = factorize(N, rng_for("twist", N), trial_bound=1 << 20, rho_max_work=TWIST_RHO_WORK)
    return N, f, rest


# ---------- experiments ----------


def exp_brute(pool):
    print(f"\n[1] Brute force. PREDICTION: {PREDICTIONS['brute_force']}")
    rows = pool.map(task_brute, [(b, t) for b in BRUTE_BITS for t in range(BRUTE_TRIALS)], chunksize=1)
    write_csv("brute_force.csv", rows)
    fit, xs, ys = size_fit(rows, "bits", "work")
    fit.update(bits=BRUTE_BITS, trials_per_size=BRUTE_TRIALS, slope_pred=1.0)
    print(f"    slope {fit['slope']}, 95% CI [{fit['ci_lo']}, {fit['ci_hi']}] (t, {fit['df']} df), predicted 1.0")
    return fit, (xs, ys)


def exp_bsgs(pool):
    print(f"\n[2] BSGS. PREDICTION: {PREDICTIONS['bsgs']}")
    rows = pool.map(task_bsgs, [(b, t) for b in BSGS_BITS for t in range(BSGS_TRIALS)], chunksize=1)
    write_csv("bsgs.csv", rows)
    tfit, xs, ys = size_fit(rows, "bits", "work")
    mfit, _, ym = size_fit(rows, "bits", "table")
    per = [r["work"] / math.sqrt(2 ** r["log2n"]) for r in rows]
    res = {"time": tfit, "memory": mfit, "work_per_sqrt_n": mean_ci(per), "bits": BSGS_BITS,
           "trials_per_size": BSGS_TRIALS, "slope_pred": 0.5,
           "table_at_40_bits": round(statistics.fmean(r["table"] for r in rows if r["bits"] == 40))}
    print(f"    time slope {tfit['slope']} [{tfit['ci_lo']}, {tfit['ci_hi']}], memory slope {mfit['slope']} "
          f"[{mfit['ci_lo']}, {mfit['ci_hi']}]; work/sqrt(n) {res['work_per_sqrt_n']['mean']} (expected about 1.5)")
    return res, (xs, ys, ym)


def exp_rho(pool):
    print(f"\n[3] Pollard rho. PREDICTION: {PREDICTIONS['rho']}")
    print(f"[4] Negation map. PREDICTION: {PREDICTIONS['negation']}")
    rows = pool.map(task_rho, [(b, t) for b in RHO_BITS for t in range(RHO_TRIALS)], chunksize=1)
    write_csv("rho.csv", rows)
    lfit, xs, yl = size_fit(rows, "bits", "rho_length")
    bfit, _, yb = size_fit(rows, "bits", "brent_work")
    nfit, _, yn = size_fit(rows, "bits", "neg_work")
    rl = mean_ci([r["rho_length_per_sqrt"] for r in rows])
    bw = mean_ci([r["brent_per_sqrt"] for r in rows])
    nw = mean_ci([r["neg_per_sqrt"] for r in rows])
    # Negation speedup: ratio of pooled means, bootstrap CI over trials.
    bp = np.array([r["brent_per_sqrt"] for r in rows])
    npr = np.array([r["neg_per_sqrt"] for r in rows])
    ratio = float(bp.mean() / npr.mean())
    brng = np.random.default_rng(SEED)
    boots = []
    for _ in range(4000):
        idx = brng.integers(0, len(rows), len(rows))
        boots.append(bp[idx].mean() / npr[idx].mean())
    lo, hi = np.percentile(boots, [2.5, 97.5])
    total_neg_steps = sum(r["neg_work"] for r in rows)
    f2 = sum(r["fruitless_2"] for r in rows)
    fl = sum(r["fruitless_long"] for r in rows)
    res = {
        "bits": RHO_BITS, "trials_per_size": RHO_TRIALS,
        "rho_length": {"slope": lfit, "per_sqrt_n": rl, "pred": 1.2533,
                       "vs_ideal_pct": round(100 * (rl["mean"] / 1.2533 - 1), 1)},
        "brent_work": {"slope": bfit, "per_sqrt_n": bw},
        "negation": {"slope": nfit, "per_sqrt_n": nw, "speedup": round(ratio, 3),
                     "speedup_ci": [round(float(lo), 3), round(float(hi), 3)], "pred": 1.414,
                     "fruitless_2": f2, "fruitless_long": fl,
                     "fruitless_2_per_1000_steps": round(1000 * f2 / total_neg_steps, 2),
                     "fruitless_long_per_1000_steps": round(1000 * fl / total_neg_steps, 3),
                     "restarts": sum(r["neg_restarts"] for r in rows)},
        "plain_restarts": sum(r["restarts"] for r in rows),
    }
    print(f"    rho length slope {lfit['slope']} [{lfit['ci_lo']}, {lfit['ci_hi']}]; rho_length/sqrt(n) "
          f"{rl['mean']} [{rl['ci_lo']}, {rl['ci_hi']}] vs 1.2533 ({res['rho_length']['vs_ideal_pct']}%)")
    print(f"    Brent work slope {bfit['slope']} [{bfit['ci_lo']}, {bfit['ci_hi']}]; Brent work/sqrt(n) "
          f"{bw['mean']} [{bw['ci_lo']}, {bw['ci_hi']}]")
    print(f"    negation: work/sqrt(n) {nw['mean']} [{nw['ci_lo']}, {nw['ci_hi']}], slope {nfit['slope']}; "
          f"speedup {ratio:.3f} [{lo:.3f}, {hi:.3f}] vs 1.414; fruitless 2-cycles {f2} "
          f"({res['negation']['fruitless_2_per_1000_steps']} per 1000 steps), longer {fl}, "
          f"restarts {res['negation']['restarts']}")
    return res, (xs, yl, yb, yn)


def exp_pohlig_hellman(pool):
    print(f"\n[5] Pohlig-Hellman. PREDICTION: {PREDICTIONS['pohlig_hellman']}")
    scans = pool.map(task_ph_scan, range(PH_SCANS), chunksize=10)
    by: dict[int, list] = {k: [] for k in PH_BUCKETS}
    for found in scans:
        for p, N, f, k in found:
            if k in by and len(by[k]) < PH_PER_BUCKET:
                by[k].append((p, N, f, k))
    picked = [e for k in PH_BUCKETS for e in by[k]]
    print(f"    {PH_SCANS} random {PH_CURVE_BITS}-bit primes scanned; curves per bucket "
          + ", ".join(f"{k}: {len(by[k])}" for k in PH_BUCKETS))
    rows = pool.map(task_ph, picked, chunksize=1)
    write_csv("pohlig_hellman.csv", rows)
    x = [r["log2q"] for r in rows]
    fit_total = ols(x, [math.log2(r["work"]) for r in rows])
    fit_bsgs = ols(x, [math.log2(r["bsgs_work"]) for r in rows])
    fit_lq = ols(x, [math.log2(r["largest_q_bsgs_work"]) for r in rows])
    res = {"curve_bits": PH_CURVE_BITS, "curves": len(rows), "buckets": PH_BUCKETS,
           "total_work": fit_total, "bsgs_work": fit_bsgs, "largest_q_bsgs_work": fit_lq, "slope_pred": 0.5,
           "median_log2n": round(statistics.median(r["log2n"] for r in rows), 2)}
    print(f"    total work slope {fit_total['slope']} [{fit_total['ci_lo']}, {fit_total['ci_hi']}]; "
          f"BSGS part slope {fit_bsgs['slope']} [{fit_bsgs['ci_lo']}, {fit_bsgs['ci_hi']}]; "
          f"BSGS on the largest factor alone slope {fit_lq['slope']} [{fit_lq['ci_lo']}, {fit_lq['ci_hi']}] (predicted 0.5)")
    return res, rows


def exp_invalid_curve(pool):
    print(f"\n[6] Invalid-curve leak. PREDICTION: {PREDICTIONS['invalid_curve']}")
    rng = rng_for("invalid")
    curve = make_prime_order_curve(48, rng)
    d = rng.randrange(1, curve.n)
    Q = jacobian_scalar_mult(d, curve.generator)
    leak = ecdlp.invalid_curve_leak(curve, lambda P: ecdlp.scalar_mult_unchecked(d, P, curve), rng,
                                    max_q=1 << 20, public_key=Q)
    toy = {"curve_bits": curve.n.bit_length(), "queries": leak["queries"], "primes": leak["moduli"],
           "bits_leaked": round(leak["bits_leaked"], 2), "bits_left": round(max(0.0, math.log2(curve.n) - leak["bits_leaked"]), 2),
           "finish_work": leak["finish_work"], "d_recovered": leak["d"] == d}
    print(f"    toy {toy['curve_bits']}-bit curve: {toy['queries']} queries leak {toy['bits_leaked']} bits; "
          f"{toy['bits_left']} bits left, finished with {toy['finish_work']} group operations using the public key; "
          f"d recovered: {toy['d_recovered']}")
    # secp256k1: factor the five other j=0 orders (no attack is run).
    others = [N for N in j0_orders(SECP256K1.p) if N != SECP256K1.n]
    twists = []
    usable: dict[int, int] = {}  # odd prime q <= 2^40 -> highest power seen in any twist order
    for N, f, rest in pool.map(task_twist, others, chunksize=1):
        for q, e in f.items():
            if q > 2 and q.bit_length() <= TWIST_FEASIBLE_BITS:
                usable[q] = max(usable.get(q, 0), e)
        twists.append({"order_bits": N.bit_length(), "order_hex": f"{N:x}",
                       "factors": {str(q): e for q, e in f.items()},
                       "factor_bits": {str(q): q.bit_length() for q in f},
                       "unfactored_bits": [r.bit_length() for r in rest]})
    total = sum(e * math.log2(q) for q, e in usable.items())
    print("    secp256k1 twists (factors found; unfactored cofactor sizes):")
    for t in twists:
        print(f"      {t['order_bits']} bits: factor bits {list(t['factor_bits'].values())}, unfactored {t['unfactored_bits']}")
    print(f"    distinct odd prime powers with q <= 2^40 across all five: {len(usable)}, "
          f"together {total:.1f} bits of d (n has 256 bits); largest q {max(usable).bit_length()} bits")
    return {"toy": toy, "secp256k1_twists": twists,
            "secp256k1_usable_primes": {str(q): e for q, e in sorted(usable.items())},
            "secp256k1_leak_bits_found": round(total, 1),
            "secp256k1_bits_left": round(256 - total, 1),
            "largest_usable_q_bits": max(usable).bit_length(),
            "twist_rho_work": TWIST_RHO_WORK}


def extrapolation(rho_res) -> dict:
    c_rho = rho_res["rho_length"]["per_sqrt_n"]["mean"]
    speed = rho_res["negation"]["speedup"]
    n_bits = 256
    plain = c_rho * 2.0 ** (n_bits / 2)
    neg = plain / speed
    glv = neg / math.sqrt(3)
    year = 365.25 * 24 * 3600
    out = {"label": "model output, not measured",
           "rho_constant": c_rho, "negation_speedup": speed,
           "log2_ops_plain": round(math.log2(plain), 2), "log2_ops_negation": round(math.log2(neg), 2),
           "log2_ops_negation_glv_prior": round(math.log2(glv), 2),
           "assumed_ops_per_second": ASSUMED_OPS_PER_SECOND,
           "years_negation_at_assumed_rate": float(f"{neg / ASSUMED_OPS_PER_SECOND / year:.3g}")}
    print(f"\n[7] Extrapolation to secp256k1 (MODEL OUTPUT): plain rho 2^{out['log2_ops_plain']}, with negation "
          f"2^{out['log2_ops_negation']}, with the GLV endomorphism too (prior-only) 2^{out['log2_ops_negation_glv_prior']} "
          f"group operations; at an ASSUMED {ASSUMED_OPS_PER_SECOND:.0e} ops/s: {out['years_negation_at_assumed_rate']:.3g} years")
    return out


def plots(brute_xy, bsgs_xy, rho_xy, ph_rows, fits):
    fig, ax = plt.subplots(figsize=(7.5, 4.8))
    xs, ys = brute_xy
    ax.plot(xs, ys, "o-", color=BLUE, markersize=8, linewidth=2, label=f"brute force (slope {fits['brute']:.3f})")
    xs, ys, _ = bsgs_xy
    ax.plot(xs, ys, "o-", color=ORANGE, markersize=8, linewidth=2, label=f"BSGS (slope {fits['bsgs']:.3f})")
    xs, yl, _, yn = rho_xy
    ax.plot(xs, yl, "o-", color=AQUA, markersize=8, linewidth=2, label=f"rho, steps to collision (slope {fits['rho']:.3f})")
    ax.plot(xs, yn, "o-", color=YELLOW, markersize=8, linewidth=2, label=f"rho with negation map (slope {fits['neg']:.3f})")
    ax.set_xlabel("log2(group order n)")
    ax.set_ylabel("log2(mean group operations)")
    ax.set_title("Generic ECDLP attacks: brute force ~ n, the rest ~ sqrt(n)", loc="left")
    style(ax)
    ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(OUT / "generic_attacks.png", dpi=150)
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(7, 4.5))
    x = [r["log2q"] for r in ph_rows]
    ax.plot(x, [math.log2(r["work"]) for r in ph_rows], "o", color=BLUE, markersize=8,
            label=f"total work (slope {fits['ph_total']:.3f})")
    ax.plot(x, [math.log2(r["bsgs_work"]) for r in ph_rows], "o", color=ORANGE, markersize=8,
            label=f"BSGS part (slope {fits['ph_bsgs']:.3f})")
    ax.plot(x, [math.log2(r["largest_q_bsgs_work"]) for r in ph_rows], "o", color=AQUA, markersize=8,
            label=f"BSGS on the largest factor only (slope {fits['ph_lq']:.3f})")
    ax.set_xlabel("log2(largest prime factor of n)")
    ax.set_ylabel("log2(group operations)")
    ax.set_title(f"Pohlig-Hellman on {PH_CURVE_BITS}-bit curves: cost follows the largest prime factor", loc="left")
    style(ax)
    ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(OUT / "pohlig_hellman.png", dpi=150)
    plt.close(fig)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "predictions.json").write_text(json.dumps(PREDICTIONS, indent=2) + "\n")
    t0 = time.time()
    results = {"seed": SEED, "workers": WORKERS}
    with Pool(WORKERS) as pool:
        results["brute_force"], brute_xy = exp_brute(pool)
        results["bsgs"], bsgs_xy = exp_bsgs(pool)
        results["rho"], rho_xy = exp_rho(pool)
        results["pohlig_hellman"], ph_rows = exp_pohlig_hellman(pool)
        results["invalid_curve"] = exp_invalid_curve(pool)
    results["extrapolation"] = extrapolation(results["rho"])
    plots(brute_xy, bsgs_xy, rho_xy, ph_rows, {
        "brute": results["brute_force"]["slope"], "bsgs": results["bsgs"]["time"]["slope"],
        "rho": results["rho"]["rho_length"]["slope"]["slope"], "neg": results["rho"]["negation"]["slope"]["slope"],
        "ph_total": results["pohlig_hellman"]["total_work"]["slope"],
        "ph_bsgs": results["pohlig_hellman"]["bsgs_work"]["slope"],
        "ph_lq": results["pohlig_hellman"]["largest_q_bsgs_work"]["slope"]})
    results["runtime_seconds"] = round(time.time() - t0, 1)
    (OUT / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    print(f"\nDone in {results['runtime_seconds']} s on {WORKERS} workers. Outputs in {OUT}")


if __name__ == "__main__":
    main()
