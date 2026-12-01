"""Lab 2 experiments: exponentiation cost, prime search, Miller-Rabin liars,
factoring cost and discrete-log cost.

Run from the repo root:

    python3 labs/02-number-theory/experiments.py

Writes out/predictions.json BEFORE any experiment runs, then CSVs, PNGs and
out/results.json to labs/02-number-theory/out/. Every trial has its own
fixed seed (derived from SEED, the experiment, the size and the trial
number), so results do not depend on how trials are spread across worker
processes. Runtime is a few minutes on 4 cores.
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

from cipherlab.modmath.arith import modpow  # noqa: E402
from cipherlab.modmath.dlog import dlog_brute, dlog_bsgs  # noqa: E402
from cipherlab.modmath.factor import pollard_rho, trial_division  # noqa: E402
from cipherlab.modmath.primes import (  # noqa: E402
    is_probable_prime,
    miller_rabin_round,
    random_prime,
    strong_liars,
)

SEED = 20261201
OUT = Path(__file__).resolve().parent / "out"
WORKERS = min(4, os.cpu_count() or 1)

EXP_BITS = (256, 512, 1024, 2048)
EXP_TRIALS = 250  # exponents per size
PRIME_TRIALS = {256: 4000, 512: 2000, 1024: 800, 2048: 200}
LIAR_COMPOSITES = 2000
LIAR_BITS = 16  # random odd composites n in [2^15, 2^16)
CARMICHAEL = [561, 1105, 1729, 2465, 2821, 6601, 8911]
TRIAL_DIV_BITS = list(range(20, 49, 4))  # bit length of n; 64 would need ~2^31 divisions each
RHO_BITS = list(range(20, 65, 4))
FACTOR_TRIALS = {"trial": 10, "rho": 50}
BRUTE_BITS = list(range(16, 29, 2))  # bit length of the safe prime p
BSGS_BITS = list(range(16, 41, 4))
DLOG_TRIALS = {"brute": 12, "bsgs": 20}

PREDICTIONS = {
    "modexp": "square-and-multiply needs about bits squarings plus bits/2 multiplies: "
              "(squarings + multiplies) / bits ~ 1.5 (exactly 1.5 * (L - 1) / L in expectation)",
    "prime_search": "prime number theorem: about ln(2^bits) / 2 odd candidates per prime "
                    "(88.7 at 256, 177.4 at 512, 354.9 at 1024, 709.8 at 2048 bits)",
    "liars": "share of strong liars among bases 1..n-1 is at most 1/4 (Rabin bound) for odd composite n; "
             "the median over random composites is far below it",
    "factoring": "slope of log2(work) on bits of n: 0.5 for trial division (work ~ sqrt(n)), "
                 "0.25 for Pollard rho (work ~ n^(1/4))",
    "dlog": "slope of log2(work) on bits of p: 1.0 for brute force, 0.5 for BSGS (time and memory ~ sqrt(order))",
}

BLUE, ORANGE, TEXT2 = "#257de0", "#f47230", "#666666"


# ---------- helpers ----------


def rng_for(*parts) -> random.Random:
    return random.Random("/".join(str(p) for p in (SEED, *parts)))


def t_quantile(p: float, df: int) -> float:
    """Student-t quantile by numerically integrating the density (no scipy)."""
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
    return {"slope": round(slope, 4), "intercept": round(intercept, 3), "se": round(se, 4),
            "df": n - 2, "ci_lo": round(slope - t * se, 4), "ci_hi": round(slope + t * se, 4)}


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


def safe_prime(bits: int, rng: random.Random) -> int:
    while True:
        q, _ = random_prime(bits - 1, rng)
        if is_probable_prime(2 * q + 1):
            return 2 * q + 1


def balanced_semiprime(bits: int, rng: random.Random) -> tuple[int, int, int]:
    while True:
        p, _ = random_prime(bits // 2, rng)
        q, _ = random_prime(bits - bits // 2, rng)
        if p != q and (p * q).bit_length() == bits:
            return p * q, p, q


# ---------- worker tasks (top level so multiprocessing can pickle them) ----------


def task_prime(args):
    bits, trial = args
    return bits, trial, random_prime(bits, rng_for("prime", bits, trial))[1]


def task_factor(args):
    method, bits, trial = args
    rng = rng_for("factor", method, bits, trial)
    n, p, q = balanced_semiprime(bits, rng)
    f, work = trial_division(n) if method == "trial" else pollard_rho(n, rng)
    assert f in (p, q)
    return method, bits, trial, work


def task_dlog(args):
    method, bits, trial = args
    rng = rng_for("dlog", bits, trial)  # same group and target for both methods
    p = safe_prime(bits, rng)
    q = (p - 1) // 2
    x = rng.randrange(q)
    h = pow(4, x, p)  # 4 generates the subgroup of prime order q
    if method == "brute":
        got, work = dlog_brute(4, h, p, order=q)
        mem = 1
    else:
        got, work, mem = dlog_bsgs(4, h, p, order=q)
    assert got == x
    return method, bits, trial, work, mem


def count_liars_numpy(n: int) -> int:
    """Number of strong liars of odd n < 2^16, vectorised over all bases 1..n-1."""
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    a = np.arange(1, n, dtype=np.uint64)
    nn = np.uint64(n)
    x = np.ones_like(a)
    base = a % nn
    e = d
    while e:  # right-to-left square-and-multiply; products stay below 2^32
        if e & 1:
            x = x * base % nn
        base = base * base % nn
        e >>= 1
    ok = (x == 1) | (x == n - 1)
    for _ in range(s - 1):
        x = x * x % nn
        ok |= x == n - 1
    return int(ok.sum())


# ---------- experiments ----------


def exp_modexp() -> dict:
    print(f"\n[1] Exponentiation cost. PREDICTION: {PREDICTIONS['modexp']}")
    rows, per_size = [], {}
    for bits in EXP_BITS:
        rng = rng_for("modexp", bits)
        ratios = []
        for t in range(EXP_TRIALS):
            e = rng.getrandbits(bits) | (1 << (bits - 1))
            m = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
            b = rng.randrange(2, m)
            r, sq, mul = modpow(b, e, m, count=True)
            assert r == pow(b, e, m)
            ratios.append((sq + mul) / bits)
            rows.append((bits, t, sq, mul))
        per_size[bits] = {"mean": round(statistics.fmean(ratios), 4), "sd": round(statistics.stdev(ratios), 4),
                          "predicted": round(1.5 * (bits - 1) / bits, 4)}
        print(f"    {bits:4d} bits: (sq + mul) / bits mean {per_size[bits]['mean']:.4f}, "
              f"sd {per_size[bits]['sd']:.4f}, predicted {per_size[bits]['predicted']:.4f}")
    write_csv("modexp.csv", ["bits", "trial", "squarings", "multiplications"], rows)
    allr = [(sq + mul) / bits for bits, _, sq, mul in rows]
    res = {"trials_per_size": EXP_TRIALS, "mean": round(statistics.fmean(allr), 4),
           "sd": round(statistics.stdev(allr), 4), "per_size": per_size}
    print(f"    all sizes: mean {res['mean']:.4f}, sd {res['sd']:.4f} (predicted about 1.5)")
    return res


def exp_prime_search(pool) -> dict:
    print(f"\n[2] Prime search. PREDICTION: {PREDICTIONS['prime_search']}")
    print(f"    trials: {PRIME_TRIALS}")
    tasks = [(b, t) for b, k in PRIME_TRIALS.items() for t in range(k)]
    rows = sorted(pool.map(task_prime, tasks, chunksize=4))
    write_csv("prime_search.csv", ["bits", "trial", "candidates_tried"], rows)
    res = {}
    for bits in PRIME_TRIALS:
        v = np.array([c for b, _, c in rows if b == bits], float)
        mean, se = v.mean(), v.std(ddof=1) / math.sqrt(len(v))
        pred = bits * math.log(2) / 2
        res[bits] = {"trials": len(v), "mean": round(mean, 1), "ci_lo": round(mean - 1.96 * se, 1),
                     "ci_hi": round(mean + 1.96 * se, 1), "predicted": round(pred, 1),
                     "ratio": round(mean / pred, 3)}
        print(f"    {bits:4d} bits: mean {mean:7.1f}, 95% CI [{mean - 1.96 * se:.1f}, {mean + 1.96 * se:.1f}], "
              f"predicted {pred:.1f}, ratio {mean / pred:.3f}")
    fig, ax = plt.subplots(figsize=(7, 4.5))
    bs = list(PRIME_TRIALS)
    ax.plot(bs, [res[b]["predicted"] for b in bs], color=ORANGE, linewidth=2, label="prediction ln(2^bits) / 2")
    ax.errorbar(bs, [res[b]["mean"] for b in bs],
                yerr=[[res[b]["mean"] - res[b]["ci_lo"] for b in bs], [res[b]["ci_hi"] - res[b]["mean"] for b in bs]],
                fmt="o", color=BLUE, markersize=8, capsize=3, linewidth=2, label="observed mean, 95% CI")
    ax.set_xticks(bs, [str(b) for b in bs])
    ax.set_xlabel("prime size (bits)")
    ax.set_ylabel("odd candidates tried per prime")
    ax.set_title("Random prime search: candidates grow linearly with bits", loc="left")
    style(ax)
    ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(OUT / "prime_search.png", dpi=150)
    plt.close(fig)
    return res


def exp_liars() -> dict:
    print(f"\n[3] Miller-Rabin liars. PREDICTION: {PREDICTIONS['liars']}")
    rng = rng_for("liars")
    comps: list[int] = []
    seen = set()
    while len(comps) < LIAR_COMPOSITES:
        n = rng.randrange(2 ** (LIAR_BITS - 1) + 1, 2**LIAR_BITS, 2)
        if n in seen or is_probable_prime(n):
            continue
        seen.add(n)
        comps.append(n)
    # Cross-check the vectorised counter against the pure-Python strong_liars on a few.
    for n in comps[:5] + CARMICHAEL:
        assert count_liars_numpy(n) == len(strong_liars(n)), n
    shares = []
    rows = []
    for n in comps:
        k = count_liars_numpy(n)
        shares.append(k / (n - 1))
        rows.append((n, k, k / (n - 1)))
    write_csv("liars_random.csv", ["n", "strong_liars", "share"], rows)
    carm = []
    for n in CARMICHAEL:
        k = len(strong_liars(n))
        carm.append({"n": n, "liars": k, "share": round(k / (n - 1), 5)})
    sh = np.array(shares)
    worst_i = int(sh.argmax())
    res = {
        "random": {"count": LIAR_COMPOSITES, "bits": LIAR_BITS, "median_share": float(f"{np.median(sh):.3g}"),
                   "mean_share": float(f"{sh.mean():.3g}"), "max_share": round(float(sh.max()), 4),
                   "max_n": comps[worst_i], "share_at_most_2_liars": round(float(np.mean([r[1] <= 2 for r in rows])), 3)},
        "carmichael": carm,
        "carmichael_max_share": max(c["share"] for c in carm),
        "bound": 0.25,
    }
    print(f"    {LIAR_COMPOSITES} random odd {LIAR_BITS}-bit composites: median share {res['random']['median_share']}, "
          f"mean {res['random']['mean_share']}, worst {res['random']['max_share']} (n = {comps[worst_i]}); "
          f"only the trivial liars 1 and n-1 for {res['random']['share_at_most_2_liars']:.1%}")
    print(f"    Carmichael: " + ", ".join(f"{c['n']}: {c['share']}" for c in carm))

    fig, ax = plt.subplots(figsize=(7, 4.5))
    bins = np.logspace(-5, 0, 41)
    ax.hist(sh, bins=bins, color=BLUE, label=f"{LIAR_COMPOSITES} random odd 16-bit composites")
    for i, c in enumerate(carm):
        ax.axvline(c["share"], color=ORANGE, linewidth=1, label="Carmichael numbers" if i == 0 else None)
    ax.axvline(0.25, color=TEXT2, linestyle="--", linewidth=1.5, label="Rabin bound 1/4")
    ax.set_xscale("log")
    ax.set_xlabel("share of bases 1..n-1 that are strong liars")
    ax.set_ylabel("composites")
    ax.set_title("Miller-Rabin strong liars sit far below the 1/4 bound", loc="left")
    style(ax)
    ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(OUT / "liars.png", dpi=150)
    plt.close(fig)
    return res


def fit_and_plot(name, xlabel, series, preds, title, out_png):
    """series: {method: {bits: [work...]}}; preds: {method: slope}."""
    res = {}
    fig, ax = plt.subplots(figsize=(7, 4.5))
    for color, (method, data) in zip((BLUE, ORANGE), series.items()):
        bits = sorted(data)
        y = [math.log2(statistics.fmean(data[b])) for b in bits]
        fit = ols(bits, y)
        fit["slope_pred"] = preds[method]
        fit["bits"] = bits
        fit["trials_per_size"] = len(data[bits[0]])
        fit["mean_work"] = {b: round(statistics.fmean(data[b]), 1) for b in bits}
        res[method] = fit
        print(f"    {method:6s}: slope {fit['slope']:.4f}, 95% CI [{fit['ci_lo']:.4f}, {fit['ci_hi']:.4f}] "
              f"(OLS, t with {fit['df']} df), predicted {preds[method]}; intercept {fit['intercept']}")
        xs = np.array(bits, float)
        ax.plot(xs, fit["intercept"] + fit["slope"] * xs, color=color, linewidth=2,
                label=f"{method}: fitted slope {fit['slope']:.3f} (predicted {preds[method]})")
        ax.plot(bits, y, "o", color=color, markersize=8)
    ax.set_xlabel(xlabel)
    ax.set_ylabel("log2(mean work)")
    ax.set_title(title, loc="left")
    style(ax)
    ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(OUT / out_png, dpi=150)
    plt.close(fig)
    return res


def exp_factoring(pool) -> dict:
    print(f"\n[4] Factoring cost. PREDICTION: {PREDICTIONS['factoring']}")
    print(f"    trial division bits {TRIAL_DIV_BITS}, rho bits {RHO_BITS}, trials {FACTOR_TRIALS}")
    tasks = [("trial", b, t) for b in TRIAL_DIV_BITS for t in range(FACTOR_TRIALS["trial"])]
    tasks += [("rho", b, t) for b in RHO_BITS for t in range(FACTOR_TRIALS["rho"])]
    rows = sorted(pool.map(task_factor, tasks, chunksize=1))
    write_csv("factoring.csv", ["method", "bits", "trial", "work"], rows)
    series = {"trial": {}, "rho": {}}
    for method, bits, _, work in rows:
        series[method].setdefault(bits, []).append(work)
    return fit_and_plot("factoring", "bit length of n = p * q (balanced primes)", series,
                        {"trial": 0.5, "rho": 0.25},
                        "Factoring work: trial division ~ n^(1/2), Pollard rho ~ n^(1/4)", "factoring.png")


def exp_dlog(pool) -> dict:
    print(f"\n[5] Discrete-log cost. PREDICTION: {PREDICTIONS['dlog']}")
    print(f"    brute bits {BRUTE_BITS}, BSGS bits {BSGS_BITS}, trials {DLOG_TRIALS}")
    tasks = [("brute", b, t) for b in BRUTE_BITS for t in range(DLOG_TRIALS["brute"])]
    tasks += [("bsgs", b, t) for b in BSGS_BITS for t in range(DLOG_TRIALS["bsgs"])]
    rows = sorted(pool.map(task_dlog, tasks, chunksize=1))
    write_csv("dlog.csv", ["method", "bits", "trial", "work", "table_entries"], rows)
    series = {"brute": {}, "bsgs": {}}
    mem: dict[int, list[int]] = {}
    for method, bits, _, work, m in rows:
        series[method].setdefault(bits, []).append(work)
        if method == "bsgs":
            mem.setdefault(bits, []).append(m)
    res = fit_and_plot("dlog", "bit length of the safe prime p (subgroup order (p-1)/2)", series,
                       {"brute": 1.0, "bsgs": 0.5},
                       "Discrete-log work: brute force ~ order, BSGS ~ sqrt(order)", "dlog.png")
    mb = sorted(mem)
    res["bsgs"]["mean_table_entries"] = {b: round(statistics.fmean(mem[b]), 1) for b in mb}
    res["bsgs"]["memory_fit"] = ols(mb, [math.log2(statistics.fmean(mem[b])) for b in mb])
    print(f"    BSGS memory (table entries): slope {res['bsgs']['memory_fit']['slope']:.4f}, "
          f"at 40 bits {res['bsgs']['mean_table_entries'][40]:.0f} entries")
    return res


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "predictions.json").write_text(json.dumps(PREDICTIONS, indent=2) + "\n")
    t0 = time.time()
    results = {"seed": SEED, "workers": WORKERS}
    results["modexp"] = exp_modexp()
    with Pool(WORKERS) as pool:
        results["prime_search"] = exp_prime_search(pool)
        results["liars"] = exp_liars()
        results["factoring"] = exp_factoring(pool)
        results["dlog"] = exp_dlog(pool)
    results["runtime_seconds"] = round(time.time() - t0, 1)
    (OUT / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    print(f"\nDone in {results['runtime_seconds']} s on {WORKERS} workers. Outputs in {OUT}")


if __name__ == "__main__":
    main()
