"""Lab 7 experiments: soundness, zero-knowledge (simulator indistinguishability),
Shamir perfect secrecy, the whitepaper's fuzz-testing bound, proof-of-reserves audit power.

Run from the repo root:

    python3 labs/07-zero-knowledge/experiments.py

Writes out/predictions.json BEFORE any experiment runs, then CSVs, PNGs and
out/results.json to labs/07-zero-knowledge/out/. Fixed seed.
"""

from __future__ import annotations

import csv
import hashlib
import json
import math
import random
import time
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

from cipherlab.ec.toycurves import make_prime_order_curve  # noqa: E402
from cipherlab.zk import schnorr_id as sid  # noqa: E402
from cipherlab.zk import shamir  # noqa: E402
from cipherlab.zk.costs import (  # noqa: E402
    cheat_success,
    fuzz_pass_probability,
    log2_fuzz_pass_probability,
    reserves_detection,
    tests_needed,
)
from cipherlab.zk.fiat_shamir import fs_test_selection  # noqa: E402
from cipherlab.zk.reserves import build, verify_inclusion  # noqa: E402

SEED = 20261206
OUT = Path(__file__).resolve().parent / "out"

TOY_BITS = 12  # prime-order j=0 toy curve from Lab 4, order about 2^12
SOUND_TRIALS = {1: 100_000, 4: 200_000, 8: 400_000}
ROUND_TRIALS = 100_000
ZK_TRANSCRIPTS = 200_000
ZK_C_BITS = 8
LEAKY_TRANSCRIPTS = 20_000
SHAMIR_P, SHAMIR_T = 257, 3
SHAMIR_SETS = 200
SHAMIR_RANDOM = 100_000
FUZZ_F = [0.01, 0.05, 0.10]
FUZZ_N = [10, 50, 100, 200, 300]
FUZZ_TRIALS = 10_000
RES_CASES = [(0.01, 10), (0.05, 10), (0.01, 100)]
RES_TRIALS = 200_000
RES_TREE_TRIALS = 1_000

PREDICTIONS = {
    "soundness": {str(b): cheat_success(b) for b in SOUND_TRIALS} | {"rounds": "2^(-c_bits * t)"},
    "zero_knowledge": "real and simulated transcripts have the same distribution: s uniform on [0, n), R uniform "
                      "over the group; chi-square tests not rejected. Leaky provers (k in [0, n/4), or k reused) "
                      "are rejected.",
    "zero_knowledge_replication": "added after the first run rejected one of six tests (s, real vs simulated, "
                                  "p about 0.014): an independent replication with seed SEED + 1, same sizes and "
                                  "the same prediction",
    "shamir": "with t - 1 = 2 shares fixed, the secret over all 257 completions is uniform on GF(257): "
              "each value exactly once; chi-square not rejected",
    "fuzz": {"rule": "(1 - f)^N", "whitepaper_log2": round(log2_fuzz_pass_probability(0.01, 9024), 2),
             "tests_needed_128": tests_needed(0.01, 128), "label": "computed, not simulated"},
    "reserves": {f"p={p}, m={m}": round(reserves_detection(p, m), 4) for p, m in RES_CASES},
}

BLUE, ORANGE, AQUA, YELLOW, TEXT2 = "#257de0", "#f47230", "#00b894", "#f2a600", "#666666"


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


def wilson(s: int, n: int, z: float = 1.959964):
    p = s / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return c - h, c + h


def sig(x: float) -> float:
    return float(f"{x:.4g}")


def chi2_p_approx(stat: float, df: int) -> float:
    """Upper-tail p-value from the normal approximation (stat - df) / sqrt(2 df); fine for df in the thousands."""
    return 0.5 * math.erfc((stat - df) / math.sqrt(2 * df) / math.sqrt(2))


def chi2_crit(df: int, z: float = 1.6448536269514722) -> float:
    """Upper-5% chi-square critical value, Wilson-Hilferty (as in Lab 1)."""
    a = 2 / (9 * df)
    return df * (1 - a + z * math.sqrt(a)) ** 3


def chi2_uniform(counts: np.ndarray) -> dict:
    exp = counts.sum() / len(counts)
    stat = float(((counts - exp) ** 2 / exp).sum())
    df = len(counts) - 1
    crit = chi2_crit(df)
    return {"chi2": round(stat, 1), "df": df, "crit_5pct": round(crit, 1), "rejected": stat > crit,
            "p_approx": round(chi2_p_approx(stat, df), 4)}


def chi2_two_sample(a: np.ndarray, b: np.ndarray) -> dict:
    """Homogeneity test of two count vectors over the same categories (2 x K table)."""
    mask = (a + b) > 0
    a, b = a[mask].astype(float), b[mask].astype(float)
    tot = a + b
    ea, eb = tot * a.sum() / tot.sum(), tot * b.sum() / tot.sum()
    stat = float(((a - ea) ** 2 / ea).sum() + ((b - eb) ** 2 / eb).sum())
    df = len(a) - 1
    crit = chi2_crit(df)
    return {"chi2": round(stat, 1), "df": df, "crit_5pct": round(crit, 1), "rejected": stat > crit,
            "p_approx": round(chi2_p_approx(stat, df), 4)}


# ---------- 1. soundness ----------


def exp_soundness(curve, rng):
    print(f"\n[1] Soundness. PREDICTION: {PREDICTIONS['soundness']}")
    x = rng.randrange(1, curve.n)
    X = x * curve.generator
    out = {}
    for c_bits, trials in SOUND_TRIALS.items():
        wins = 0
        for _ in range(trials):
            R, guess, s = sid.cheating_prover(X, c_bits, curve, rng)
            c = sid.verifier_challenge(c_bits, rng)
            wins += sid.verify(X, sid.Transcript(R, c, s), curve)
        lo, hi = wilson(wins, trials)
        pred = cheat_success(c_bits)
        out[str(c_bits)] = {"trials": trials, "observed": sig(wins / trials), "ci": [sig(lo), sig(hi)],
                            "predicted": sig(pred), "covered": lo <= pred <= hi}
        print(f"    {c_bits}-bit challenges: {wins / trials:.5f} [{lo:.5f}, {hi:.5f}], predicted {pred:.6f}")
    rounds = {}
    for t in range(1, 9):
        wins = 0
        for _ in range(ROUND_TRIALS):
            ok = True
            for _ in range(t):
                R, guess, s = sid.cheating_prover(X, 1, curve, rng)
                if not sid.verify(X, sid.Transcript(R, sid.verifier_challenge(1, rng), s), curve):
                    ok = False
                    break
            wins += ok
        lo, hi = wilson(wins, ROUND_TRIALS)
        pred = cheat_success(1, t)
        rounds[str(t)] = {"observed": sig(wins / ROUND_TRIALS), "ci": [sig(lo), sig(hi)], "predicted": sig(pred),
                          "covered": lo <= pred <= hi}
    out["rounds_1bit"] = rounds
    print("    1-bit challenges over t rounds: " + ", ".join(f"t={t}: {v['observed']} (pred {v['predicted']})" for t, v in rounds.items()))
    return out


# ---------- 2. zero-knowledge ----------


def exp_zero_knowledge(curve, rng):
    print(f"\n[2] Zero-knowledge. PREDICTION: {PREDICTIONS['zero_knowledge']}")
    n = curve.n
    G = curve.generator
    x = rng.randrange(1, n)
    X = x * G
    # Precomputed multiples, built by repeated addition: Gtab[i] = iG, Xtab[i] = iX (no x needed for Xtab).
    Gtab, Xtab = [curve.infinity], [curve.infinity]
    for _ in range(n - 1):
        Gtab.append(Gtab[-1] + G)
        Xtab.append(Xtab[-1] + X)
    label = {(P.x, P.y): i for i, P in enumerate(Gtab)}
    C = 2**ZK_C_BITS

    def real(k_draw):
        k, c = k_draw(), rng.randrange(C)
        R = Gtab[k]
        s = (k + c * x) % n
        assert Gtab[s] == R + Xtab[c]  # accepting
        return label[(R.x, R.y)], s

    def simulated():
        c, s = rng.randrange(C), rng.randrange(n)
        R = Gtab[s] - Xtab[c]  # R = sG - cX, without x
        return label[(R.x, R.y)], s

    def counts(pairs):
        r = np.zeros(n, dtype=np.int64)
        s = np.zeros(n, dtype=np.int64)
        for a, b in pairs:
            r[a] += 1
            s[b] += 1
        return r, s

    real_r, real_s = counts(real(lambda: rng.randrange(n)) for _ in range(ZK_TRANSCRIPTS))
    sim_r, sim_s = counts(simulated() for _ in range(ZK_TRANSCRIPTS))
    res = {"curve_order": n, "c_bits": ZK_C_BITS, "transcripts_each": ZK_TRANSCRIPTS,
           "real_s_vs_uniform": chi2_uniform(real_s), "sim_s_vs_uniform": chi2_uniform(sim_s),
           "real_R_vs_uniform": chi2_uniform(real_r), "sim_R_vs_uniform": chi2_uniform(sim_r),
           "s_real_vs_sim": chi2_two_sample(real_s, sim_s), "R_real_vs_sim": chi2_two_sample(real_r, sim_r)}
    # Controls: leaky provers.
    biased_r, biased_s = counts(real(lambda: rng.randrange(n // 4)) for _ in range(LEAKY_TRANSCRIPTS))
    k_fixed = rng.randrange(n)
    reuse_r, reuse_s = counts(real(lambda: k_fixed) for _ in range(LEAKY_TRANSCRIPTS))
    sub_r, sub_s = counts(simulated() for _ in range(LEAKY_TRANSCRIPTS))
    res["leaky_biased_k"] = {"R_vs_sim": chi2_two_sample(biased_r, sub_r), "s_vs_sim": chi2_two_sample(biased_s, sub_s),
                             "transcripts": LEAKY_TRANSCRIPTS}
    res["leaky_reused_k"] = {"R_vs_sim": chi2_two_sample(reuse_r, sub_r), "distinct_R": int((reuse_r > 0).sum()),
                             "transcripts": LEAKY_TRANSCRIPTS}
    for key in ("s_real_vs_sim", "R_real_vs_sim", "real_s_vs_uniform", "sim_R_vs_uniform"):
        v = res[key]
        print(f"    {key:20s} chi2 {v['chi2']} (df {v['df']}, crit {v['crit_5pct']}): {'REJECT' if v['rejected'] else 'not rejected'}")
    for key in ("leaky_biased_k", "leaky_reused_k"):
        v = res[key]["R_vs_sim"]
        print(f"    {key:20s} R chi2 {v['chi2']} (df {v['df']}, crit {v['crit_5pct']}): {'REJECT' if v['rejected'] else 'not rejected'}")
    return res


# ---------- 3. Shamir ----------


def exp_shamir(rng):
    print(f"\n[3] Shamir. PREDICTION: {PREDICTIONS['shamir']}")
    p, t = SHAMIR_P, SHAMIR_T
    counts = np.zeros(p, dtype=np.int64)
    exact_each_once = True
    for _ in range(SHAMIR_SETS):
        shares = shamir.split(rng.randrange(p), t, t, p, rng)
        fixed = shares[: t - 1]
        xs = shares[t - 1][0]
        per = np.zeros(p, dtype=np.int64)
        for y in range(p):  # every possible value of the missing share
            per[shamir.combine(fixed + [(xs, y)], p)] += 1
        exact_each_once &= bool((per == 1).all())
        counts += per
    rand_counts = np.zeros(p, dtype=np.int64)
    for _ in range(SHAMIR_RANDOM):
        shares = shamir.split(rng.randrange(p), t, t, p, rng)
        rand_counts[shamir.combine(shares[: t - 1] + [(shares[t - 1][0], rng.randrange(p))], p)] += 1
    res = {"p": p, "t": t, "share_sets": SHAMIR_SETS, "each_secret_exactly_once": exact_each_once,
           "all_completions_chi2": chi2_uniform(counts), "random_completions": SHAMIR_RANDOM,
           "random_completions_chi2": chi2_uniform(rand_counts)}
    print(f"    {SHAMIR_SETS} sets of {t - 1} shares, all {p} completions each: every secret exactly once = "
          f"{exact_each_once}; chi2 {res['all_completions_chi2']['chi2']}; random completions chi2 "
          f"{res['random_completions_chi2']['chi2']} (crit {res['random_completions_chi2']['crit_5pct']})")
    return res


# ---------- 4. fuzz bound ----------


def exp_fuzz(rng):
    print(f"\n[4] Fuzz-testing bound. PREDICTION: {PREDICTIONS['fuzz']}")
    rows, sims = [], {}
    for f in FUZZ_F:
        threshold = int(f * 2**64)
        for N in FUZZ_N:
            passed = 0
            for trial in range(FUZZ_TRIALS):
                circuit_id = f"circuit/{f}/{N}/{trial}/{rng.random()}".encode()
                tests = fs_test_selection(circuit_id, N)
                # The circuit is wrong on input w when a hash of (circuit, w) falls in the bottom f of its range.
                ok = all(int.from_bytes(hashlib.sha256(circuit_id + w.to_bytes(8, "big")).digest()[:8], "big") >= threshold
                         for w in tests)
                passed += ok
            lo, hi = wilson(passed, FUZZ_TRIALS)
            pred = fuzz_pass_probability(f, N)
            sims[f"f={f},N={N}"] = {"observed": sig(passed / FUZZ_TRIALS), "ci": [sig(lo), sig(hi)],
                                    "predicted": sig(pred), "covered": lo <= pred <= hi}
            rows.append((f, N, passed / FUZZ_TRIALS, pred))
    write_csv("fuzz.csv", ["f", "N", "observed_pass", "predicted_pass"], rows)
    covered = sum(v["covered"] for v in sims.values())
    computed = {"f": 0.01, "N": 9024, "log2_pass": round(log2_fuzz_pass_probability(0.01, 9024), 2),
                "tests_needed_128": tests_needed(0.01, 128), "label": "computed, not simulated"}
    print(f"    simulated: {covered} of {len(sims)} CIs cover (1 - f)^N; computed f = 0.01, N = 9024: "
          f"log2 = {computed['log2_pass']}; N for 2^-128: {computed['tests_needed_128']}")
    return {"trials": FUZZ_TRIALS, "simulated": sims, "covered": covered, "cases": len(sims), "computed": computed}


# ---------- 5. reserves audit ----------


def exp_reserves(rng, nrng):
    print(f"\n[5] Proof-of-reserves audit. PREDICTION: {PREDICTIONS['reserves']}")
    res = {}
    for p, m in RES_CASES:
        detected = int((nrng.binomial(m, p, RES_TRIALS) > 0).sum())
        lo, hi = wilson(detected, RES_TRIALS)
        pred = reserves_detection(p, m)
        res[f"p={p}, m={m}"] = {"observed": sig(detected / RES_TRIALS), "ci": [sig(lo), sig(hi)],
                                "predicted": sig(pred), "covered": lo <= pred <= hi}
        print(f"    p = {p}, m = {m}: {detected / RES_TRIALS:.4f} [{lo:.4f}, {hi:.4f}], predicted {pred:.4f}")
    # The same with a real tree: 200 customers, 10 left out; each checks with p = 0.05.
    customers = [(f"c{i}".encode(), rng.randrange(1, 1000)) for i in range(200)]
    omitted = set(rng.sample(range(200), 10))
    tree = build([c for i, c in enumerate(customers) if i not in omitted])
    root = tree.root()
    index = {c[0]: j for j, c in enumerate(c for i, c in enumerate(customers) if i not in omitted)}
    detected = 0
    for _ in range(RES_TREE_TRIALS):
        found = False
        for i, cust in enumerate(customers):
            if rng.random() < 0.05:
                j = index.get(cust[0])
                if j is None or not verify_inclusion(cust, tree.inclusion_proof(j), root):
                    found = True
        detected += found
    lo, hi = wilson(detected, RES_TREE_TRIALS)
    res["real_tree_200_customers_m10_p0.05"] = {"observed": sig(detected / RES_TREE_TRIALS), "ci": [sig(lo), sig(hi)],
                                                 "predicted": sig(reserves_detection(0.05, 10)),
                                                 "trials": RES_TREE_TRIALS}
    print(f"    real tree, 200 customers, 10 omitted, p = 0.05: {detected / RES_TREE_TRIALS:.4f} [{lo:.4f}, {hi:.4f}], "
          f"predicted {reserves_detection(0.05, 10):.4f}")
    fig, ax = plt.subplots(figsize=(7, 4.3))
    ps = np.logspace(-3, np.log10(0.3), 60)
    for color, m in zip((BLUE, ORANGE, AQUA, YELLOW), (1, 10, 100, 1000)):
        ax.plot(ps, [reserves_detection(p, m) for p in ps], color=color, linewidth=2, label=f"{m} account{'s' if m > 1 else ''} left out")
    for (p, m), v in ((k, v) for k, v in zip(RES_CASES, [res[f"p={p}, m={m}"] for p, m in RES_CASES])):
        ax.plot([p], [v["observed"]], "o", color=TEXT2, markersize=7)
    ax.set_xscale("log")
    ax.set_xlabel("share of customers who check their inclusion proof (p)")
    ax.set_ylabel("chance the omission is detected")
    ax.set_title("Proof of reserves: detection = 1 - (1 - p)^m; dots simulated", loc="left")
    style(ax)
    ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(OUT / "reserves_detection.png", dpi=150)
    plt.close(fig)
    return res


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "predictions.json").write_text(json.dumps(PREDICTIONS, indent=2) + "\n")
    rng = random.Random(SEED)
    nrng = np.random.default_rng(SEED)
    t0 = time.time()
    curve = make_prime_order_curve(TOY_BITS, rng)
    results = {"seed": SEED, "toy_curve": {"p": curve.p, "b": curve.b, "n": curve.n}}
    results["soundness"] = exp_soundness(curve, rng)
    results["zero_knowledge"] = exp_zero_knowledge(curve, rng)
    print("    replication with an independent seed (added after the first run; see predictions.json):")
    results["zero_knowledge_replication"] = exp_zero_knowledge(curve, random.Random(SEED + 1))
    results["shamir"] = exp_shamir(rng)
    results["fuzz"] = exp_fuzz(rng)
    results["reserves"] = exp_reserves(rng, nrng)
    results["runtime_seconds"] = round(time.time() - t0, 1)
    (OUT / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    print(f"\nDone in {results['runtime_seconds']} s. Outputs in {OUT}")


if __name__ == "__main__":
    main()
