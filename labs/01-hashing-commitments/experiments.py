"""Lab 1 experiments: avalanche, birthday collisions, preimages, and the cost model.

Run from the repo root:

    python3 labs/01-hashing-commitments/experiments.py

Writes CSVs and PNGs to labs/01-hashing-commitments/out/. Every experiment
prints (and saves to out/predictions.json) its prediction before it runs.
Fixed seed; reproducible. Runtime is about two minutes on one core.
"""

from __future__ import annotations

import csv
import hashlib
import json
import math
import time
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

from cipherlab.hashing.costs import collision_work, preimage_work, years_at  # noqa: E402

SEED = 20261130
OUT = Path(__file__).resolve().parent / "out"

AVALANCHE_N = 10_000
BIRTHDAY_TRIALS = {16: 200, 20: 200, 24: 200, 28: 100, 32: 100}
PREIMAGE_TRIALS = {8: 200, 12: 200, 16: 200, 20: 100}

# Illustrative assumption, NOT a live figure: 1e21 hashes per second (1,000 EH/s),
# roughly the order of magnitude of the Bitcoin network's hashrate in the mid-2020s.
ASSUMED_HASHRATE = 1e21

# Chart colours (reference palette, light mode): observed = slot 1, predicted = slot 2.
BLUE, ORANGE, TEXT2 = "#257de0", "#f47230", "#666666"

PREDICTIONS = {
    "avalanche": "bits changed ~ Binomial(256, 0.5): mean 128, sd 8; chi-square GOF not rejected at 5%",
    "birthday": "mean tries ~ sqrt(pi/2) * 2^(k/2); slope of log2(mean) on k = 0.5, intercept log2(1.2533) = 0.326",
    "preimage": "mean tries ~ 2^k; slope of log2(mean) on k = 1.0, intercept 0",
}


# ---------- small statistics helpers (no scipy) ----------


def t_quantile(p: float, df: int) -> float:
    """Student-t quantile by numerically integrating the density and bisecting."""
    c = math.exp(math.lgamma((df + 1) / 2) - math.lgamma(df / 2)) / math.sqrt(df * math.pi)
    xs = np.linspace(0.0, 60.0, 600_001)
    pdf = c * (1 + xs**2 / df) ** (-(df + 1) / 2)
    cdf = 0.5 + np.concatenate([[0.0], np.cumsum((pdf[1:] + pdf[:-1]) / 2 * np.diff(xs))])
    return float(np.interp(p, cdf, xs))


def chi2_crit_wilson_hilferty(df: int, z: float = 1.6448536269514722) -> float:
    """Upper-5% chi-square critical value: df * (1 - 2/(9 df) + z sqrt(2/(9 df)))^3."""
    a = 2 / (9 * df)
    return df * (1 - a + z * math.sqrt(a)) ** 3


def ols_slope_ci(x: np.ndarray, y: np.ndarray, level: float = 0.95) -> dict:
    n = len(x)
    xm = x - x.mean()
    slope = float((xm * (y - y.mean())).sum() / (xm**2).sum())
    intercept = float(y.mean() - slope * x.mean())
    resid = y - (intercept + slope * x)
    s2 = float((resid**2).sum() / (n - 2))
    se = math.sqrt(s2 / float((xm**2).sum()))
    t = t_quantile(0.5 + level / 2, n - 2)
    return {"slope": slope, "intercept": intercept, "se": se, "df": n - 2, "t": t,
            "lo": slope - t * se, "hi": slope + t * se}


def bootstrap_slope_ci(ks: list[int], trials: dict[int, np.ndarray], rng, reps: int = 2000) -> tuple[float, float]:
    """Percentile CI for the slope, resampling trials within each k."""
    x = np.array(ks, dtype=float)
    slopes = np.empty(reps)
    for r in range(reps):
        y = np.array([math.log2(rng.choice(trials[k], size=len(trials[k])).mean()) for k in ks])
        xm = x - x.mean()
        slopes[r] = (xm * (y - y.mean())).sum() / (xm**2).sum()
    lo, hi = np.percentile(slopes, [2.5, 97.5])
    return float(lo), float(hi)


def truncated(prefix: bytes, i: int, k: int) -> int:
    d = hashlib.sha256(prefix + i.to_bytes(8, "big")).digest()
    return int.from_bytes(d[:8], "big") >> (64 - k)


def write_csv(name: str, header: list[str], rows) -> None:
    with open(OUT / name, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


def style(ax) -> None:
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    ax.grid(True, color="#e6e6e6", linewidth=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(colors=TEXT2)


# ---------- experiments ----------


def avalanche(rng) -> dict:
    print(f"\n[1] Avalanche. PREDICTION: {PREDICTIONS['avalanche']}")
    changed = np.empty(AVALANCHE_N, dtype=int)
    for t in range(AVALANCHE_N):
        x = bytearray(rng.bytes(64))
        h1 = hashlib.sha256(x).digest()
        bit = int(rng.integers(0, 512))
        x[bit // 8] ^= 1 << (bit % 8)
        h2 = hashlib.sha256(x).digest()
        changed[t] = (int.from_bytes(h1, "big") ^ int.from_bytes(h2, "big")).bit_count()
    write_csv("avalanche.csv", ["trial", "bits_changed"], enumerate(changed.tolist()))

    # Chi-square goodness of fit against Binomial(256, 0.5), pooling tails so every
    # expected count is at least 5.
    pmf = np.array([math.comb(256, k) for k in range(257)], dtype=float) / 2.0**256
    expected = AVALANCHE_N * pmf
    observed = np.bincount(changed, minlength=257).astype(float)
    lo = int(np.argmax(expected >= 5))
    hi = 256 - int(np.argmax(expected[::-1] >= 5))
    obs_b = np.concatenate([[observed[:lo + 1].sum()], observed[lo + 1:hi], [observed[hi:].sum()]])
    exp_b = np.concatenate([[expected[:lo + 1].sum()], expected[lo + 1:hi], [expected[hi:].sum()]])
    stat = float(((obs_b - exp_b) ** 2 / exp_b).sum())
    df = len(obs_b) - 1
    crit = chi2_crit_wilson_hilferty(df)

    res = {"n": AVALANCHE_N, "mean": float(changed.mean()), "sd": float(changed.std(ddof=1)),
           "chi2": stat, "df": df, "crit_5pct": crit, "bins": f"<= {lo}, {lo + 1}..{hi - 1}, >= {hi}",
           "rejected": stat > crit}
    print(f"    observed mean {res['mean']:.3f}, sd {res['sd']:.3f}; chi2 = {stat:.2f}, df = {df}, "
          f"5% critical (Wilson-Hilferty) = {crit:.2f} -> {'REJECT' if res['rejected'] else 'not rejected'}")

    fig, ax = plt.subplots(figsize=(8, 4.5))
    ks = np.arange(257)
    ax.bar(ks, observed, width=0.8, color=BLUE, label=f"observed (n = {AVALANCHE_N:,})")
    ax.plot(ks, expected, color=ORANGE, linewidth=2, label="Binomial(256, 0.5) prediction")
    ax.set_xlim(90, 166)
    ax.set_xlabel("output bits changed after flipping one input bit")
    ax.set_ylabel("count")
    ax.set_title(f"SHA-256 avalanche: mean {res['mean']:.2f}, sd {res['sd']:.2f} "
                 f"(predicted 128, 8)", loc="left")
    style(ax)
    ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(OUT / "avalanche.png", dpi=150)
    plt.close(fig)
    return res


def search_experiment(name: str, trials_per_k: dict[int, int], run_trial, predict, slope_pred, rng) -> dict:
    print(f"\n[{'2' if name == 'birthday' else '3'}] {name.title()}. PREDICTION: {PREDICTIONS[name]}")
    print(f"    trials per k: {trials_per_k}")
    ks = sorted(trials_per_k)
    trials: dict[int, np.ndarray] = {}
    rows = []
    for k in ks:
        t0 = time.time()
        trials[k] = np.array([run_trial(k, t) for t in range(trials_per_k[k])], dtype=float)
        rows += [(k, t, int(v)) for t, v in enumerate(trials[k])]
        m = trials[k].mean()
        se = trials[k].std(ddof=1) / math.sqrt(len(trials[k]))
        print(f"    k={k:2d}: mean tries {m:12.1f} (se {se:9.1f}), predicted {predict(k):12.1f}, "
              f"ratio {m / predict(k):.3f}  [{time.time() - t0:.1f}s]")
    write_csv(f"{name}.csv", ["k", "trial", "tries"], rows)

    x = np.array(ks, dtype=float)
    y = np.array([math.log2(trials[k].mean()) for k in ks])
    fit = ols_slope_ci(x, y)
    fit["boot_lo"], fit["boot_hi"] = bootstrap_slope_ci(ks, trials, rng)
    fit["slope_pred"] = slope_pred
    fit["per_k"] = {k: {"trials": len(trials[k]), "mean": float(trials[k].mean()),
                        "se": float(trials[k].std(ddof=1) / math.sqrt(len(trials[k]))),
                        "predicted": predict(k)} for k in ks}
    print(f"    slope of log2(mean tries) on k: {fit['slope']:.4f}, 95% CI (OLS, t_{fit['df']}) "
          f"[{fit['lo']:.4f}, {fit['hi']:.4f}], bootstrap [{fit['boot_lo']:.4f}, {fit['boot_hi']:.4f}]; "
          f"predicted {slope_pred}; intercept {fit['intercept']:.3f}")

    fig, ax = plt.subplots(figsize=(7, 4.5))
    kk = np.linspace(min(ks), max(ks), 100)
    ax.plot(kk, [math.log2(predict(v)) for v in kk], color=ORANGE, linewidth=2,
            label=f"prediction (slope {slope_pred})")
    yerr = [[y[i] - math.log2(max(trials[k].mean() - 1.96 * fit['per_k'][k]['se'], 1)) for i, k in enumerate(ks)],
            [math.log2(trials[k].mean() + 1.96 * fit['per_k'][k]['se']) - y[i] for i, k in enumerate(ks)]]
    ax.errorbar(x, y, yerr=yerr, fmt="o", color=BLUE, markersize=8, capsize=3, linewidth=2,
                label=f"observed mean, 95% CI (fitted slope {fit['slope']:.3f})")
    ax.set_xlabel("hash truncated to k bits")
    ax.set_ylabel("log2(mean tries)")
    ax.set_xticks(ks)
    ax.set_title(f"Truncated SHA-256: {name} cost grows as 2^({slope_pred} k)", loc="left")
    style(ax)
    ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(OUT / f"{name}.png", dpi=150)
    plt.close(fig)
    return fit


def birthday_trial(k: int, t: int) -> int:
    prefix = f"cipherlab/birthday/k{k}/t{t}/".encode()
    seen = set()
    i = 0
    while True:
        v = truncated(prefix, i, k)
        i += 1
        if v in seen:
            return i
        seen.add(v)


def make_preimage_trial(rng):
    def preimage_trial(k: int, t: int) -> int:
        target = int(rng.integers(0, 2**k))
        prefix = f"cipherlab/preimage/k{k}/t{t}/".encode()
        i = 0
        while True:
            i += 1
            if truncated(prefix, i, k) == target:
                return i
    return preimage_trial


def cost_model() -> dict:
    print("\n[4] Cost model for full SHA-256 (generic attacks only).")
    print(f"    ASSUMPTION (illustrative, not a live figure): {ASSUMED_HASHRATE:.0e} hashes/second.")
    out = {}
    for label, work in (("collision", collision_work(256)), ("preimage", preimage_work(256))):
        yrs = years_at(work, ASSUMED_HASHRATE)
        out[label] = {"work": work, "log2_work": math.log2(work), "years": yrs}
        print(f"    {label:9s}: ~2^{math.log2(work):.1f} = {work:.3e} hashes -> {yrs:.3e} years")
    print("    For scale, the universe is about 1.4e10 years old.")
    return out


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "predictions.json").write_text(json.dumps(PREDICTIONS, indent=2) + "\n")
    rng = np.random.default_rng(SEED)
    t0 = time.time()
    results = {
        "seed": SEED,
        "avalanche": avalanche(rng),
        "birthday": search_experiment("birthday", BIRTHDAY_TRIALS, birthday_trial, collision_work, 0.5, rng),
        "preimage": search_experiment("preimage", PREIMAGE_TRIALS, make_preimage_trial(rng), preimage_work, 1.0, rng),
        "cost_model": cost_model(),
        "assumed_hashrate": ASSUMED_HASHRATE,
    }
    results["runtime_seconds"] = round(time.time() - t0, 1)
    (OUT / "results.json").write_text(json.dumps(results, indent=2, default=float) + "\n")
    print(f"\nDone in {results['runtime_seconds']} s. Outputs in {OUT}")


if __name__ == "__main__":
    main()
