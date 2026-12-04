"""Lab 5 experiments: on-spend race, congestion, difficulty adjustment, synthetic exposure.

Run from the repo root:

    python3 labs/05-bitcoin/experiments.py

Writes out/predictions.json BEFORE any experiment runs, then CSVs, PNGs and
out/results.json to labs/05-bitcoin/out/. Fixed seed; well under a minute.
"""

from __future__ import annotations

import csv
import json
import math
import time
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

from cipherlab.btc.encoding import witness_script  # noqa: E402
from cipherlab.btc.scripts import classify, exposure_totals, unspent_at  # noqa: E402
from cipherlab.btc.timing import mean_block_time, on_spend_success  # noqa: E402

SEED = 20261204
OUT = Path(__file__).resolve().parent / "out"

T_ATTACK = 9.0  # minutes
CHAINS = {"Bitcoin": 10.0, "Litecoin": 2.5, "Zcash": 1.25, "Dogecoin": 1.0}  # mean block time, minutes
RACE_DRAWS = 1_000_000
CONGESTION_K = [1, 2, 3, 4, 5, 6]
CONGESTION_DRAWS = 1_000_000
RATES = [0.0, 0.02, 0.05, 0.10]
PERIODS = 100_000  # difficulty periods simulated per growth rate (201.6M blocks)
BATCH = 1_000  # periods per batch for batch-means CIs
CLAMP_JUMP = 5.0
LEDGER_N = 200_000

TARGET_TIMESPAN = 14 * 24 * 60 * 60  # 1,209,600 s, Bitcoin Core chainparams.cpp
INTERVAL = 2016

PREDICTIONS = {
    "race": {name: round(on_spend_success(T_ATTACK, mu), 6) for name, mu in CHAINS.items()},
    "race_rule": "attack succeeds if the next block takes longer than T = 9 min: exp(-T / mean)",
    "congestion": {str(k): round(on_spend_success(T_ATTACK, 10.0, k), 6) for k in CONGESTION_K},
    "congestion_rule": "Bitcoin, confirmation after k blocks: Erlang survival sum_{i<k} exp(-T/mu) (T/mu)^i / i!",
    "difficulty": {
        "prompt_prediction_s": round(600 * 2015 / 2016, 2),
        "prompt_reasoning": "600 * 2015/2016 (the timespan spans 2015 intervals)",
        "first_order_from_pow_cpp_s": round(600 * 2016 / 2015, 2),
        "first_order_reasoning": "at 600 s per block the window measures 2015 * 600 = 1,209,000 s < 1,209,600 s, "
                                 "so Core raises difficulty: blocks settle near 600 * 2016/2015",
        "exact_s": round(mean_block_time(0.0), 2),
        "exact_reasoning": "next mean = 1,209,600 / G with G a sum of 2015 unit exponentials; E[1/G] = 1/2014",
        "growth": {str(r): {"prompt": round(600 * 2015 / 2016 / (1 + r), 2), "exact": round(mean_block_time(r), 2)}
                   for r in RATES},
        "clamp": "a 5x hashrate jump: that period ~600.6/5 = 120 s; next retarget is clamped at 4x, so the "
                 "following period ~480 s, then back near 600 s",
    },
    "synthetic_exposure": "exposure() recovers the planted structural and operational shares exactly",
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


def wilson(successes: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    p = successes / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return c - h, c + h


def fmt(p: float) -> float:
    return float(f"{p:.4g}")


# ---------- 1. on-spend race ----------


def exp_race(rng):
    print(f"\n[1] On-spend race, T = {T_ATTACK:g} min. PREDICTION: {PREDICTIONS['race']}")
    res, curve_rows = {}, []
    for name, mu in CHAINS.items():
        draws = rng.exponential(mu, RACE_DRAWS)
        s = int((draws > T_ATTACK).sum())
        lo, hi = wilson(s, RACE_DRAWS)
        pred = on_spend_success(T_ATTACK, mu)
        res[name] = {"mean_block_min": mu, "blocks": RACE_DRAWS, "observed": fmt(s / RACE_DRAWS),
                     "ci": [fmt(lo), fmt(hi)], "predicted": fmt(pred), "covered": lo <= pred <= hi}
        print(f"    {name:9s} mean {mu:5.2f} min: observed {s / RACE_DRAWS:.6f} [{lo:.6f}, {hi:.6f}], predicted {pred:.6f}")
        for T in range(1, 31):
            curve_rows.append((name, T, float((draws > T).mean()), on_spend_success(T, mu)))
    write_csv("race_curve.csv", ["chain", "T_min", "observed", "predicted"], curve_rows)
    fig, ax = plt.subplots(figsize=(7.5, 4.6))
    for color, name in zip((BLUE, ORANGE, AQUA, YELLOW), CHAINS):
        rows = [r for r in curve_rows if r[0] == name]
        Ts = [r[1] for r in rows]
        ax.plot(Ts, [r[3] for r in rows], color=color, linewidth=2, label=f"{name} ({CHAINS[name]:g} min blocks)")
        obs = [r[2] for r in rows]
        ax.plot([t for t, o in zip(Ts, obs) if o > 0], [o for o in obs if o > 0], "o", color=color, markersize=4)
    ax.axvline(T_ATTACK, color=TEXT2, linestyle="--", linewidth=1)
    ax.set_yscale("log")
    ax.set_ylim(1e-6, 1.2)
    ax.set_xlabel("attack time T (minutes)")
    ax.set_ylabel("chance the attack beats the next block")
    ax.set_title("On-spend race: exp(-T / mean block time); dots simulated, lines formula", loc="left")
    style(ax)
    ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(OUT / "race_curve.png", dpi=150)
    plt.close(fig)
    return res


# ---------- 2. congestion ----------


def exp_congestion(rng):
    print(f"\n[2] Congestion (Bitcoin, T = 9 min). PREDICTION: {PREDICTIONS['congestion']}")
    res = {}
    for k in CONGESTION_K:
        draws = rng.gamma(k, 10.0, CONGESTION_DRAWS)  # sum of k exponential block times
        s = int((draws > T_ATTACK).sum())
        lo, hi = wilson(s, CONGESTION_DRAWS)
        pred = on_spend_success(T_ATTACK, 10.0, k)
        res[str(k)] = {"observed": fmt(s / CONGESTION_DRAWS), "ci": [fmt(lo), fmt(hi)], "predicted": fmt(pred),
                       "covered": lo <= pred <= hi}
        print(f"    k={k}: observed {s / CONGESTION_DRAWS:.5f} [{lo:.5f}, {hi:.5f}], predicted {pred:.5f}")
    return res


# ---------- 3. difficulty adjustment ----------


def simulate_retarget(rng, r: float, periods: int, jump_at: int | None = None, jump: float = 1.0):
    """Bitcoin's retarget with hashrate growing by r per period (and an optional one-off jump).

    Each period has 2016 exponential intervals with mean m. Core's window sees the
    last 2015 of them; the next period's mean is m * T/clamp(T_act) * (hashrate ratio)^-1.
    Returns per-period (mean interval, period duration).
    """
    m = 600.0
    means = np.empty(periods)
    durations = np.empty(periods)
    first = rng.exponential(1.0, periods)  # interval into the period's first block (not measured)
    rest = rng.gamma(INTERVAL - 1, 1.0, periods)  # the 2015 measured intervals, in units of m
    for t in range(periods):
        means[t] = m
        durations[t] = m * (first[t] + rest[t])
        actual = m * rest[t]
        actual = min(max(actual, TARGET_TIMESPAN / 4), TARGET_TIMESPAN * 4)
        growth = (1.0 + r) * (jump if jump_at is not None and t + 1 == jump_at else 1.0)
        m = m * TARGET_TIMESPAN / actual / growth
    return means, durations


def exp_difficulty(rng):
    print(f"\n[3] Difficulty adjustment. PREDICTIONS: prompt {PREDICTIONS['difficulty']['prompt_prediction_s']} s, "
          f"first-order {PREDICTIONS['difficulty']['first_order_from_pow_cpp_s']} s, "
          f"exact {PREDICTIONS['difficulty']['exact_s']} s (r = 0)")
    res = {}
    for r in RATES:
        means, durations = simulate_retarget(rng, r, PERIODS)
        burn = 100
        d = durations[burn:]
        mean_bt = float(d.sum() / (len(d) * INTERVAL))
        batches = d[: len(d) // BATCH * BATCH].reshape(-1, BATCH).sum(axis=1) / (BATCH * INTERVAL)
        se = float(batches.std(ddof=1) / math.sqrt(len(batches)))
        pred_exact = mean_block_time(r)
        pred_prompt = 600 * 2015 / 2016 / (1 + r)
        lo, hi = mean_bt - 1.96 * se, mean_bt + 1.96 * se
        res[str(r)] = {"mean_block_s": round(mean_bt, 3), "ci": [round(lo, 3), round(hi, 3)],
                       "predicted_exact": round(pred_exact, 3), "predicted_prompt": round(pred_prompt, 3),
                       "exact_covered": lo <= pred_exact <= hi, "prompt_covered": lo <= pred_prompt <= hi,
                       "blocks": len(d) * INTERVAL}
        print(f"    r = {r:4.0%}: mean block time {mean_bt:.3f} s [{lo:.3f}, {hi:.3f}]; exact {pred_exact:.3f}, "
              f"prompt {pred_prompt:.3f}")
    # Clamp: constant hashrate, a 5x jump at period 200.
    means, _ = simulate_retarget(rng, 0.0, 400, jump_at=200, jump=CLAMP_JUMP)
    clamp = {"periods": {str(t): round(float(means[t]), 1) for t in range(198, 204)}}
    print(f"    5x hashrate jump at period 200: period means {clamp['periods']}")
    res["clamp"] = clamp
    write_csv("clamp_series.csv", ["period", "mean_interval_s"], [(t, float(m)) for t, m in enumerate(means)])
    fig, ax = plt.subplots(figsize=(7, 4.2))
    ts = list(range(190, 215))
    ax.plot(ts, means[190:215], "o-", color=BLUE, markersize=6, linewidth=2, label="mean block interval per period")
    ax.axhline(600, color=TEXT2, linestyle="--", linewidth=1, label="600 s target")
    ax.set_xlabel("difficulty period (2016 blocks)")
    ax.set_ylabel("mean block interval (s)")
    ax.set_title("A 5x hashrate jump: blocks at ~120 s, then the 4x clamp leaves ~480 s", loc="left")
    style(ax)
    ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(OUT / "difficulty_clamp.png", dpi=150)
    plt.close(fig)
    return res


# ---------- 4. synthetic exposure ----------

PLANTED_TYPES = {  # share of outputs by script type
    "pubkey": 0.05, "multisig": 0.005, "witness_v1_taproot": 0.10, "pubkeyhash": 0.35, "scripthash": 0.15,
    "witness_v0_keyhash": 0.25, "witness_v0_scripthash": 0.07, "nulldata": 0.015, "nonstandard": 0.01,
}
REUSE_P = 0.30  # chance an address-bearing output's address was spent at or before the as-of time
LATE_P = 0.10  # chance it was first spent only after the as-of time


def _script(kind: str, rnd: np.random.Generator) -> bytes:
    b = lambda n: rnd.bytes(n)  # noqa: E731
    if kind == "pubkey":
        return bytes([33, 2]) + b(32) + b"\xac"
    if kind == "multisig":
        return b"\x51" + bytes([33, 3]) + b(32) + bytes([33, 2]) + b(32) + b"\x52\xae"
    if kind == "witness_v1_taproot":
        return witness_script(1, b(32))
    if kind == "pubkeyhash":
        return b"\x76\xa9\x14" + b(20) + b"\x88\xac"
    if kind == "scripthash":
        return b"\xa9\x14" + b(20) + b"\x87"
    if kind == "witness_v0_keyhash":
        return witness_script(0, b(20))
    if kind == "witness_v0_scripthash":
        return witness_script(0, b(32))
    if kind == "nulldata":
        return b"\x6a\x08" + b(8)
    return b"\x51\x51\x93"  # OP_1 OP_1 OP_ADD: nonstandard


def exp_synthetic(rng):
    print(f"\n[4] Synthetic exposure. PREDICTION: {PREDICTIONS['synthetic_exposure']}")
    as_of = 1_000_000
    kinds = list(PLANTED_TYPES)
    choice = rng.choice(len(kinds), size=LEDGER_N, p=np.array(list(PLANTED_TYPES.values())))
    outputs, first_spend = [], {}
    planted = {"structural": 0, "operational": 0, "not_exposed": 0}
    for i, c in enumerate(choice):
        kind = kinds[c]
        spk = _script(kind, rng)
        has_addr = kind not in ("nulldata", "nonstandard", "pubkey", "multisig")
        addr = f"addr{i}" if has_addr else None
        value = int(rng.integers(1_000, 10**9))
        created = int(rng.integers(0, as_of))
        spent = None if rng.random() > 0.2 else int(rng.integers(created, 2 * as_of))
        outputs.append({"type": classify(spk), "address": addr, "value": value, "created": created, "spent": spent})
        if addr is not None:
            u = rng.random()
            if u < REUSE_P:
                first_spend[addr] = int(rng.integers(0, as_of + 1))  # at or before as-of
            elif u < REUSE_P + LATE_P:
                first_spend[addr] = int(rng.integers(as_of + 1, 2 * as_of))  # only after as-of
        live = spent is None or spent > as_of
        if live:
            if kind in ("pubkey", "multisig", "witness_v1_taproot"):
                planted["structural"] += value
            elif addr is not None and first_spend.get(addr, as_of + 1) <= as_of:
                planted["operational"] += value
            else:
                planted["not_exposed"] += value
        assert outputs[-1]["type"] == kind, (kind, outputs[-1]["type"])
    live = unspent_at(outputs, as_of)
    tot = exposure_totals(live, first_spend, as_of)
    total = sum(planted.values())
    res = {"outputs": LEDGER_N, "unspent": len(live), "reuse_p": REUSE_P, "late_p": LATE_P,
           "planted_share": {k: round(v / total, 6) for k, v in planted.items()},
           "recovered_share": {k: round(tot[k] / tot["total"], 6) for k in planted},
           "exact_match": all(tot[k] == planted[k] for k in planted),
           "classifier_all_correct": True}
    print(f"    {LEDGER_N} outputs, {len(live)} unspent at as-of; planted {res['planted_share']}; "
          f"exact match: {res['exact_match']}")
    return res


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "predictions.json").write_text(json.dumps(PREDICTIONS, indent=2) + "\n")
    rng = np.random.default_rng(SEED)
    t0 = time.time()
    results = {"seed": SEED, "T_attack_min": T_ATTACK}
    results["race"] = exp_race(rng)
    results["congestion"] = exp_congestion(rng)
    results["difficulty"] = exp_difficulty(rng)
    results["synthetic_exposure"] = exp_synthetic(rng)
    results["runtime_seconds"] = round(time.time() - t0, 1)
    (OUT / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    print(f"\nDone in {results['runtime_seconds']} s. Outputs in {OUT}")


if __name__ == "__main__":
    main()
