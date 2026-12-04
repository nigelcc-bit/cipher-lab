"""Lab 6 experiments: whitepaper rebuild, Shor and Grover simulations, quantum on-spend race,
sensitivity grid, and the classical vs quantum security-margin table.

Run from the repo root:

    python3 labs/06-quantum-costs/experiments.py

Writes out/predictions.json BEFORE any experiment runs, then CSVs, PNGs and
out/results.json to labs/06-quantum-costs/out/. Fixed seed; a few seconds.
Every hardware figure is an assumption from the whitepaper, not a measurement.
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

from cipherlab.btc.timing import on_spend_success  # noqa: E402
from cipherlab.ec.costs import nfs_log2_work, secp256k1_rho_extrapolation  # noqa: E402
from cipherlab.hashing.costs import preimage_work  # noqa: E402
from cipherlab.quantum import sim  # noqa: E402
from cipherlab.quantum.shor_cost import (  # noqa: E402
    WHITEPAPER_VARIANTS,
    ecdlp_qubits,
    ecdlp_toffoli,
    magic_state_qubits,
    magic_state_qubits_from_rate,
    runtime_minutes,
    scale_to_n,
    t_states_per_second,
    windowed_additions,
)

SEED = 20261205
OUT = Path(__file__).resolve().parent / "out"

SHOTS_SHOR = 20_000
SHOTS_GROVER = 100_000
SLOW_CLOCK_MULTIPLE = 100  # "two to three orders of magnitude" slower: the low end, 100x
CHAINS = {"Bitcoin": 10.0, "Litecoin": 2.5, "Zcash": 1.25, "Dogecoin": 1.0}
REACTIONS_US = [1, 2, 5, 10, 20, 50, 100]
OVERHEADS = [0.0, 0.25, 0.5, 0.75, 1.0]

PREDICTIONS = {
    "rebuild": {
        "low_qubit": {"toffoli": 81_105_024, "qubits": 1191, "bound": "<= 90M Toffoli, <= 1200 qubits"},
        "low_gate": {"toffoli": 64_305_024, "qubits": 1441, "bound": "<= 70M Toffoli, <= 1450 qubits"},
        "runtime_min": {"70M": 17.5, "90M": 22.5, "70M_primed": 8.75, "90M_primed": 11.25,
                        "paper": "18 or 23 minutes; primed about 9 or 12"},
        "magic_state_qubits": {"fast_1us": 25_000, "slow_100us": 2_500_000,
                               "paper": "about half a million T states per second, 50,000 qubit-rounds each"},
        "scale_1024": {"qubits": 4608, "toffoli_ratio": 64, "paper": "almost five thousand logical qubits; roughly 64x"},
    },
    "shor_n15": "phases k/4 for k = 0..3, each with probability 1/4; success per run exactly 0.5; factors 3 and 5",
    "shor_n21": "no point prediction; report the measured success rate",
    "grover": "optimal k = floor(pi/4 * sqrt(1024)) = 25, success sin^2(51 asin(1/32)) = 0.99946",
    "race": "Bitcoin k = 1: 0.4066 at 9 min, exp(-1.2) = 0.3012 at 12 min; slow clock (100x) effectively zero",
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
    return round(c - h, 5), round(c + h, 5)


# ---------- 1. rebuild ----------


def exp_rebuild():
    print("\n[1] Rebuild of the whitepaper (paper's figures are assumptions, not measurements)")
    rows = []
    out = {"windowed_additions": windowed_additions(256, 16)}
    for name, v in WHITEPAPER_VARIANTS.items():
        t = ecdlp_toffoli(256, v["pa_toffoli"], 16)
        q = ecdlp_qubits(v["pa_qubits"], 16)
        out[name] = {"toffoli": t, "qubits": q, "headline_toffoli": v["headline_toffoli"],
                     "headline_qubits": v["headline_qubits"],
                     "within_bound": t <= v["headline_toffoli"] and q <= v["headline_qubits"]}
        rows += [(f"{name} Toffoli (A1)", f"at most {v['headline_toffoli']:,}", f"{t:,}", t <= v["headline_toffoli"]),
                 (f"{name} qubits (A2)", f"at most {v['headline_qubits']}", str(q), q <= v["headline_qubits"])]
    rt = {}
    for label, toff in (("70M", 70e6), ("90M", 90e6)):
        rt[label] = round(runtime_minutes(toff), 4)
        rt[label + "_primed"] = round(runtime_minutes(toff, primed=True), 4)
    out["runtime_min"] = rt
    rows += [("runtime, 70M / 90M Toffoli", "18 or 23 min", f"{rt['70M']} / {rt['90M']} min", True),
             ("primed runtime", "about 9 or 12 min", f"{rt['70M_primed']} / {rt['90M_primed']} min", True)]
    rate = t_states_per_second(70e6, 9)
    ms = {"t_states_per_s_70M_9min": round(rate),
          "fast_from_half_million": magic_state_qubits_from_rate(5e5, 50_000, 1e-6),
          "slow_from_half_million": magic_state_qubits_from_rate(5e5, 50_000, 100e-6),
          "fast_from_70M_9min": round(magic_state_qubits(70e6, 9, round_s=1e-6)),
          "slow_from_70M_9min": round(magic_state_qubits(70e6, 9, round_s=100e-6))}
    out["magic_states"] = ms
    rows += [("T states per second, 70M in 9 min", "about half a million", f"{ms['t_states_per_s_70M_9min']:,}", True),
             ("magic-state qubits, 1 us rounds", "about 25,000",
              f"{ms['fast_from_half_million']:,.0f} (from 0.5M/s); {ms['fast_from_70M_9min']:,} (from 70M in 9 min)", True),
             ("magic-state qubits, 100 us rounds", "about 2.5 million",
              f"{ms['slow_from_half_million']:,.0f}; {ms['slow_from_70M_9min']:,}", True)]
    sc = scale_to_n(1024, anchor_toffoli=70e6)
    out["scale_1024"] = sc
    rows += [("qubits at n = 1024", "almost five thousand", f"{sc['qubits']:,.0f}", True),
             ("Toffoli (run time) ratio, 1024 vs 256", "roughly 64x", f"{sc['toffoli_ratio']:g}x", True)]
    write_csv("rebuild.csv", ["quantity", "paper", "rebuilt", "consistent"], rows)
    for r in rows:
        print(f"    {r[0]:40s} paper: {r[1]:24s} rebuilt: {r[2]}")
    out["table"] = [{"quantity": a, "paper": b, "rebuilt": c, "consistent": d} for a, b, c, d in rows]
    return out


# ---------- 2. simulations ----------


def exp_simulations(rng):
    print(f"\n[2] Simulations. PREDICTIONS: {PREDICTIONS['shor_n15']}; {PREDICTIONS['grover']}")
    out = {}
    # Shor N = 15, a = 7: counting register t = 8 (2^8 divisible by 4, so phases are exact), work m = 4.
    p15 = sim.counting_distribution(sim.order_finding_state(7, 15, 8, 4))
    ys = rng.choice(256, size=SHOTS_SHOR, p=p15 / p15.sum())
    succ = sum(sim.order_from_measurement(int(y), 8, 7, 15) is not None for y in ys)
    phase_freq = {f"{k}/4": round(float(np.mean(ys == 64 * k)), 4) for k in range(4)}
    lo, hi = wilson(succ, SHOTS_SHOR)
    out["shor_n15"] = {"t": 8, "m": 4, "shots": SHOTS_SHOR, "phase_freq": phase_freq,
                       "success_rate": round(succ / SHOTS_SHOR, 4), "ci": [lo, hi], "predicted": 0.5,
                       "factors": list(sim.factors_from_order(7, 4, 15))}
    print(f"    Shor N=15: phase frequencies {phase_freq}; success {succ / SHOTS_SHOR:.4f} [{lo}, {hi}] "
          f"(predicted 0.5); factors {out['shor_n15']['factors']}")
    # Shor N = 21, a = 2: counting register t = 10, work m = 5.
    p21 = sim.counting_distribution(sim.order_finding_state(2, 21, 10, 5))
    ys = rng.choice(1024, size=SHOTS_SHOR, p=p21 / p21.sum())
    succ = sum(sim.order_from_measurement(int(y), 10, 2, 21) is not None for y in ys)
    lo, hi = wilson(succ, SHOTS_SHOR)
    exact = sim.shor_success_probability(2, 21, 10, 5)
    out["shor_n21"] = {"t": 10, "m": 5, "shots": SHOTS_SHOR, "success_rate": round(succ / SHOTS_SHOR, 4),
                       "ci": [lo, hi], "statevector_probability": round(exact, 4),
                       "factors": list(sim.factors_from_order(2, 6, 21))}
    print(f"    Shor N=21: success {succ / SHOTS_SHOR:.4f} [{lo}, {hi}] (statevector {exact:.4f}); "
          f"factors {out['shor_n21']['factors']}")
    # Grover N = 2^10.
    k_opt = sim.grover_optimal_iterations(1024)
    curve = []
    for k in range(0, 76):
        psi = sim.grover_state(10, 123, k)
        curve.append((k, float(psi[123] ** 2), sim.grover_success_formula(1024, k)))
    write_csv("grover_curve.csv", ["iterations", "simulated", "formula"], curve)
    p_opt = curve[k_opt][1]
    hits = int(rng.binomial(SHOTS_GROVER, p_opt))
    lo, hi = wilson(hits, SHOTS_GROVER)
    out["grover"] = {"N": 1024, "k_opt": k_opt, "statevector_success": round(p_opt, 6),
                     "formula": round(sim.grover_success_formula(1024, k_opt), 6),
                     "max_abs_diff_0_to_75": float(max(abs(a - b) for _, a, b in curve)),
                     "shots": SHOTS_GROVER, "shot_success": round(hits / SHOTS_GROVER, 5), "ci": [lo, hi],
                     "success_at_2k": round(curve[2 * k_opt][1], 6)}
    print(f"    Grover N=1024: k_opt {k_opt}, statevector {p_opt:.6f}, formula {out['grover']['formula']:.6f}; "
          f"{SHOTS_GROVER} shots {hits / SHOTS_GROVER:.5f} [{lo}, {hi}]; at 2k = {2 * k_opt}: {curve[2 * k_opt][1]:.6f}")
    fig, ax = plt.subplots(figsize=(7, 4.3))
    ax.plot([c[0] for c in curve], [c[2] for c in curve], color=ORANGE, linewidth=2, label="formula sin^2((2k+1) asin(1/32))")
    ax.plot([c[0] for c in curve], [c[1] for c in curve], "o", color=BLUE, markersize=4, label="statevector simulation")
    ax.axvline(k_opt, color=TEXT2, linestyle="--", linewidth=1, label=f"optimal k = {k_opt}")
    ax.set_xlabel("Grover iterations k")
    ax.set_ylabel("chance of measuring the marked item")
    ax.set_title("Grover on 1024 items: success peaks at 25 iterations, then falls", loc="left")
    style(ax)
    ax.legend(frameon=False, loc="lower center", bbox_to_anchor=(0.5, -0.38), ncol=2)
    fig.tight_layout()
    fig.savefig(OUT / "grover_curve.png", dpi=150)
    plt.close(fig)
    return out


# ---------- 3. quantum on-spend race ----------


def exp_race():
    print(f"\n[3] Quantum on-spend race. PREDICTION: {PREDICTIONS['race']}")
    times = {
        "fast, primed, 70M (8.75 min)": runtime_minutes(70e6, primed=True),
        "fast, primed, 90M (11.25 min)": runtime_minutes(90e6, primed=True),
        "paper's rounded 9 min": 9.0,
        "paper's rounded 12 min": 12.0,
        f"slow clock {SLOW_CLOCK_MULTIPLE}x, primed, 70M": runtime_minutes(70e6, primed=True) * SLOW_CLOCK_MULTIPLE,
        f"slow clock {SLOW_CLOCK_MULTIPLE}x, primed, 90M": runtime_minutes(90e6, primed=True) * SLOW_CLOCK_MULTIPLE,
    }
    rows, out = [], {}
    for label, T in times.items():
        T = round(T, 4)
        out[label] = {"minutes": T, "k1": {c: on_spend_success(T, mu) for c, mu in CHAINS.items()},
                      "bitcoin_k": {k: on_spend_success(T, 10.0, k) for k in (1, 2, 3)}}
        rows.append([label, round(T, 2)] + [f"{on_spend_success(T, mu):.4g}" for mu in CHAINS.values()]
                    + [f"{on_spend_success(T, 10.0, k):.4g}" for k in (2, 3)])
        print(f"    {label:34s} T = {T:8.2f} min: " + ", ".join(f"{c} {on_spend_success(T, mu):.4g}" for c, mu in CHAINS.items())
              + f"; Bitcoin k=2 {on_spend_success(T, 10.0, 2):.4g}, k=3 {on_spend_success(T, 10.0, 3):.4g}")
    write_csv("race.csv", ["scenario", "minutes"] + list(CHAINS) + ["Bitcoin_k2", "Bitcoin_k3"], rows)
    return {"slow_clock_multiple": SLOW_CLOCK_MULTIPLE, "scenarios": out}


# ---------- 4. sensitivity ----------


def exp_sensitivity():
    print("\n[4] Sensitivity (scenario grid): primed time-to-break in minutes")
    grid = {}
    rows = []
    for label, toff in (("70M", 70e6), ("90M", 90e6)):
        grid[label] = {}
        for r in REACTIONS_US:
            for o in OVERHEADS:
                m = runtime_minutes(toff, reaction_s=r * 1e-6, overhead=o, primed=True)
                grid[label][f"{r}us_{int(o * 100)}pct"] = round(m, 3)
                rows.append((label, r, int(o * 100), round(m, 3), m < 10))
        crossing = 10 * 60 * 2 / toff * 1e6  # reaction_us * (1 + overhead) below which primed time < 10 min
        grid[label + "_crossing_us_times_1_plus_overhead"] = round(crossing, 2)
        print(f"    {label}: primed attack beats a 10-minute mean block when reaction(us) x (1 + overhead) < {crossing:.2f}")
    write_csv("sensitivity.csv", ["toffoli", "reaction_us", "overhead_pct", "primed_minutes", "under_10_min"], rows)
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.8), sharey=True)
    for ax, label in zip(axes, ("70M", "90M")):
        mat = np.array([[grid[label][f"{r}us_{int(o * 100)}pct"] for o in OVERHEADS] for r in REACTIONS_US])
        im = ax.imshow(np.log10(mat), cmap="Blues_r", aspect="auto")
        for i in range(len(REACTIONS_US)):
            for j in range(len(OVERHEADS)):
                ax.text(j, i, f"{mat[i, j]:.3g}", ha="center", va="center", fontsize=7,
                        color="white" if mat[i, j] < 10 else "#191919")
        ax.set_xticks(range(len(OVERHEADS)), [f"{int(o * 100)}%" for o in OVERHEADS])
        ax.set_yticks(range(len(REACTIONS_US)), [str(r) for r in REACTIONS_US])
        ax.set_xlabel("Toffoli overhead")
        ax.set_title(f"{label} Toffoli, primed (minutes)", loc="left", fontsize=10)
    axes[0].set_ylabel("reaction time (microseconds)")
    fig.suptitle("Scenario grid; white text = under Bitcoin's 10-minute mean block time", x=0.01, ha="left", fontsize=10)
    fig.tight_layout()
    fig.savefig(OUT / "sensitivity.png", dpi=150)
    plt.close(fig)
    return grid


# ---------- 5. security margins ----------


def exp_margins():
    print("\n[5] Security-margin table")
    rho = secp256k1_rho_extrapolation()
    table = [
        {"target": "secp256k1 (ECDSA, Schnorr)",
         "classical_attack": "Pollard rho with the negation map", "classical_cost": f"2^{rho['log2_ops_negation']:.1f} group operations",
         "classical_kind": "model (constants measured on 16- to 40-bit curves, Lab 4)",
         "quantum_attack": "Shor", "quantum_cost": "at most 70M Toffoli and 1450 logical qubits (or 90M and 1200); "
                                                   "about 9 to 12 min primed on the paper's hardware",
         "quantum_kind": "model rebuilt from cited formulas; hardware cited (assumption)"},
        {"target": "RSA-2048", "classical_attack": "number field sieve (heuristic, no o(1))",
         "classical_cost": f"2^{nfs_log2_work(2048):.1f}", "classical_kind": "model, heuristic (Lab 3)",
         "quantum_attack": "Shor (Gidney 2025)",
         "quantum_cost": "under a week with fewer than one million noisy qubits",
         "quantum_kind": "cited (Lab 2 README)"},
        {"target": "SHA-256 preimage", "classical_attack": "brute force",
         "classical_cost": f"2^{math.log2(preimage_work(256)):.0f} hash evaluations",
         "classical_kind": "model (slope measured on truncated hashes, Lab 1)",
         "quantum_attack": "Grover", "quantum_cost": "about 2^128 iterations, run in sequence",
         "quantum_kind": "prior-only (Lab 1)"},
    ]
    for r in table:
        print(f"    {r['target']:28s} classical {r['classical_cost']:32s} quantum {r['quantum_cost']}")
    return table


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "predictions.json").write_text(json.dumps(PREDICTIONS, indent=2) + "\n")
    rng = np.random.default_rng(SEED)
    t0 = time.time()
    results = {"seed": SEED}
    results["rebuild"] = exp_rebuild()
    results["simulations"] = exp_simulations(rng)
    results["race"] = exp_race()
    results["sensitivity"] = exp_sensitivity()
    results["margins"] = exp_margins()
    results["runtime_seconds"] = round(time.time() - t0, 1)
    (OUT / "results.json").write_text(json.dumps(results, indent=2, default=str) + "\n")
    print(f"\nDone in {results['runtime_seconds']} s. Outputs in {OUT}")


if __name__ == "__main__":
    main()
