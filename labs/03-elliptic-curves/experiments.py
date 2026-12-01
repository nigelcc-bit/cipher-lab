"""Lab 3 experiments: scalar multiplication cost, Hasse bound and Sato-Tate,
DER signature length, and the equal-security key-size model.

Run from the repo root:

    python3 labs/03-elliptic-curves/experiments.py

Writes out/predictions.json BEFORE any experiment runs, then CSVs, PNGs and
out/results.json to labs/03-elliptic-curves/out/. Fixed seed; about two
minutes on one core.
"""

from __future__ import annotations

import csv
import json
import math
import random
import statistics
import time
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

from cipherlab.ec import ecdsa  # noqa: E402
from cipherlab.ec.costs import der_length_distribution, equal_security_rsa_bits, nfs_log2_work  # noqa: E402
from cipherlab.ec.curve import SECP256K1, jacobian_scalar_mult, scalar_mult  # noqa: E402
from cipherlab.ec.keys import keygen  # noqa: E402
from cipherlab.modmath.primes import sieve  # noqa: E402

SEED = 20261202
OUT = Path(__file__).resolve().parent / "out"
G = SECP256K1.generator

SCALARS = 1000  # random 256-bit scalars for the operation counts
TIMING_SCALARS = 200  # scalars timed with both affine and Jacobian
ST_PRIMES = 40  # random primes between 1,000 and 20,000
ST_CURVES_PER_PRIME = 250  # random nonsingular curves per prime
DER_SIGNATURES = 20_000

DER_PRED = der_length_distribution()
DER_PRED_BTC = der_length_distribution(sighash_byte=True)

PREDICTIONS = {
    "scalar_mult": "double-and-add on a random 256-bit scalar: about 1.5 group operations per bit "
                   "(exactly 1.5 * 255 / 256 = 1.4941 in expectation for a 256-bit scalar). "
                   "Affine vs Jacobian wall time: measured only, no prediction.",
    "hasse": "every curve satisfies |x| <= 1, where t = p + 1 - #E and x = t / (2 sqrt(p))",
    "sato_tate": "across random curves x follows the semicircle (2/pi) sqrt(1 - x^2) on [-1, 1]: "
                 "mean of x = 0, mean of x^2 = 1/4",
    "der_length": {
        "rule": "DER length = 6 + len(r) + len(s); len(v) = bitlen(v) // 8 + 1; r uniform on [1, n), "
                "low-S s uniform on [1, n/2]",
        "distribution": {str(k): float(f"{v:.4g}") for k, v in DER_PRED.items() if v > 1e-9},
        "mean": round(sum(k * v for k, v in DER_PRED.items()), 4),
        "with_bitcoin_sighash_byte_mean": round(sum(k * v for k, v in DER_PRED_BTC.items()), 4),
        "schnorr_bytes": 64,
    },
    "equal_security": "model output, not measured: generic ECDLP on secp256k1 is about 2^128; "
                      "the NFS heuristic L_n[1/3, (64/9)^(1/3)] without o(1) reaches 2^128 at about "
                      f"{equal_security_rsa_bits(128):.0f} bits",
}

BLUE, ORANGE, TEXT2 = "#257de0", "#f47230", "#666666"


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


def chi2_crit_wilson_hilferty(df: int, z: float = 1.6448536269514722) -> float:
    """Upper-5% chi-square critical value (Wilson-Hilferty), as in Lab 1."""
    a = 2 / (9 * df)
    return df * (1 - a + z * math.sqrt(a)) ** 3


def mean_ci(v) -> tuple[float, float, float]:
    v = np.asarray(v, float)
    m, se = float(v.mean()), float(v.std(ddof=1) / math.sqrt(len(v)))
    return m, m - 1.96 * se, m + 1.96 * se


# ---------- 1. scalar multiplication ----------


def exp_scalar_mult(rng: random.Random) -> dict:
    print(f"\n[1] Scalar multiplication. PREDICTION: {PREDICTIONS['scalar_mult']}")
    rows, ratios = [], []
    for t in range(SCALARS):
        k = rng.getrandbits(256) | (1 << 255)
        R, dbl, add = jacobian_scalar_mult(k, G, count=True)
        rows.append((t, dbl, add))
        ratios.append((dbl + add) / 256)
    write_csv("scalar_mult.csv", ["trial", "doublings", "additions"], rows)
    m, lo, hi = mean_ci(ratios)
    # Timing: same scalars through both implementations, interleaved.
    t_aff = t_jac = 0.0
    for _ in range(TIMING_SCALARS):
        k = rng.getrandbits(256) | (1 << 255)
        t0 = time.perf_counter()
        A = scalar_mult(k, G)
        t1 = time.perf_counter()
        J = jacobian_scalar_mult(k, G)
        t2 = time.perf_counter()
        assert A == J
        t_aff += t1 - t0
        t_jac += t2 - t1
    res = {"scalars": SCALARS, "ops_per_bit_mean": round(m, 4), "ci_lo": round(lo, 4), "ci_hi": round(hi, 4),
           "ops_per_bit_sd": round(statistics.stdev(ratios), 4), "predicted": round(1.5 * 255 / 256, 4),
           "doublings_mean": round(statistics.fmean(r[1] for r in rows), 2),
           "additions_mean": round(statistics.fmean(r[2] for r in rows), 2),
           "timing_scalars": TIMING_SCALARS,
           "affine_ms": round(t_aff / TIMING_SCALARS * 1e3, 2), "jacobian_ms": round(t_jac / TIMING_SCALARS * 1e3, 2),
           "affine_over_jacobian": round(t_aff / t_jac, 2)}
    print(f"    ops per bit {m:.4f}, 95% CI [{lo:.4f}, {hi:.4f}], predicted {res['predicted']}; "
          f"doublings {res['doublings_mean']}, additions {res['additions_mean']}")
    print(f"    wall time per scalar mult: affine {res['affine_ms']} ms, Jacobian {res['jacobian_ms']} ms, "
          f"ratio {res['affine_over_jacobian']}")
    return res


# ---------- 2. Hasse and Sato-Tate ----------


def legendre_table(p: int) -> np.ndarray:
    """chi[v] for v in [0, p): 0 if v = 0, 1 if a nonzero square, -1 otherwise."""
    chi = -np.ones(p, dtype=np.int64)
    sq = (np.arange(1, p, dtype=np.int64) ** 2) % p
    chi[sq] = 1
    chi[0] = 0
    return chi


def count_points(p: int, a: int, b: int, chi: np.ndarray) -> int:
    """#E(F_p) = p + 1 + sum over x of chi(x^3 + a x + b): each x gives 1 + chi points, plus O."""
    x = np.arange(p, dtype=np.int64)
    rhs = (x * x % p * x + a * x + b) % p
    return int(p + 1 + chi[rhs].sum())


def count_points_naive(p: int, a: int, b: int) -> int:
    """Literal brute force over every (x, y), for cross-checking."""
    return 1 + sum(1 for x in range(p) for y in range(p) if (y * y - x**3 - a * x - b) % p == 0)


def exp_sato_tate(rng: random.Random) -> dict:
    print(f"\n[2] Hasse / Sato-Tate. PREDICTION: {PREDICTIONS['hasse']}; {PREDICTIONS['sato_tate']}")
    primes = [q for q in sieve(20_000) if q > 1000]
    chosen = sorted(rng.sample(primes, ST_PRIMES))
    print(f"    {ST_PRIMES} random primes in (1000, 20000], {ST_CURVES_PER_PRIME} random nonsingular curves each")
    rows, xs = [], []
    checked = 0
    for p in chosen:
        chi = legendre_table(p)
        for _ in range(ST_CURVES_PER_PRIME):
            while True:
                a, b = rng.randrange(p), rng.randrange(p)
                if (4 * a**3 + 27 * b**2) % p:
                    break
            n = count_points(p, a, b, chi)
            if checked < 3 and p < 1200:
                assert n == count_points_naive(p, a, b)
                checked += 1
            t = p + 1 - n
            x = t / (2 * math.sqrt(p))
            rows.append((p, a, b, n, t, round(x, 6)))
            xs.append(x)
    write_csv("sato_tate.csv", ["p", "a", "b", "points", "t", "x"], rows)
    xs = np.array(xs)
    m1, lo1, hi1 = mean_ci(xs)
    m2, lo2, hi2 = mean_ci(xs**2)
    res = {"primes": chosen, "curves": len(xs), "naive_count_crosschecks": checked,
           "max_abs_x": round(float(np.abs(xs).max()), 4), "violations": int((np.abs(xs) > 1).sum()),
           "mean_x": round(m1, 4), "mean_x_ci": [round(lo1, 4), round(hi1, 4)],
           "mean_x2": round(m2, 4), "mean_x2_ci": [round(lo2, 4), round(hi2, 4)]}
    print(f"    {len(xs)} curves: max |x| {res['max_abs_x']} ({res['violations']} violations of Hasse)")
    print(f"    mean x {m1:.4f}, 95% CI [{lo1:.4f}, {hi1:.4f}] (predicted 0); "
          f"mean x^2 {m2:.4f}, 95% CI [{lo2:.4f}, {hi2:.4f}] (predicted 0.25)")

    fig, ax = plt.subplots(figsize=(7, 4.5))
    ax.hist(xs, bins=40, range=(-1, 1), density=True, color=BLUE, label=f"{len(xs):,} random curves")
    grid = np.linspace(-1, 1, 400)
    ax.plot(grid, 2 / math.pi * np.sqrt(1 - grid**2), color=ORANGE, linewidth=2,
            label="Sato-Tate semicircle (2/pi) sqrt(1 - x^2)")
    ax.set_xlabel("x = (p + 1 - #E) / (2 sqrt(p))")
    ax.set_ylabel("density")
    ax.set_title("Point counts of random curves fill the Hasse interval as a semicircle", loc="left")
    style(ax)
    ax.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.5, -0.15), ncol=2)
    fig.tight_layout()
    fig.savefig(OUT / "sato_tate.png", dpi=150)
    plt.close(fig)
    return res


# ---------- 3. DER length ----------


def exp_der(rng: random.Random) -> dict:
    print(f"\n[3] DER signature length. PREDICTION: {json.dumps(PREDICTIONS['der_length']['distribution'])}, "
          f"mean {PREDICTIONS['der_length']['mean']}")
    counts: dict[int, int] = {}
    rows = []
    for t in range(DER_SIGNATURES):
        d, Q = keygen(rng)
        z = rng.getrandbits(256)
        sig = ecdsa.sign(d, z)  # RFC 6979 nonce, low-S
        ln = len(ecdsa.encode_der(sig))
        counts[ln] = counts.get(ln, 0) + 1
        rows.append((t, ln))
    write_csv("der_length.csv", ["trial", "der_bytes"], rows)
    # Chi-square: bins 71, 70 and <= 69 (pooled so every expected count is >= 5).
    obs = np.array([counts.get(71, 0), counts.get(70, 0), sum(c for k, c in counts.items() if k <= 69)], float)
    pexp = np.array([DER_PRED[71], DER_PRED[70], sum(v for k, v in DER_PRED.items() if k <= 69)])
    exp = DER_SIGNATURES * pexp
    stat = float(((obs - exp) ** 2 / exp).sum())
    df = len(obs) - 1
    crit = chi2_crit_wilson_hilferty(df)
    mean_len = sum(k * c for k, c in counts.items()) / DER_SIGNATURES
    res = {"signatures": DER_SIGNATURES, "counts": {str(k): counts[k] for k in sorted(counts)},
           "observed_share": {str(k): round(counts[k] / DER_SIGNATURES, 4) for k in sorted(counts)},
           "predicted_share": {"71": round(DER_PRED[71], 4), "70": round(DER_PRED[70], 4),
                               "<=69": round(float(pexp[2]), 4)},
           "mean_bytes": round(mean_len, 4), "predicted_mean": PREDICTIONS["der_length"]["mean"],
           "chi2": round(stat, 3), "df": df, "crit_5pct": round(crit, 3), "rejected": stat > crit,
           "schnorr_bytes": 64}
    print(f"    observed {res['counts']}, mean {mean_len:.4f} bytes; chi2 = {stat:.3f}, df = {df}, "
          f"5% critical (Wilson-Hilferty) = {crit:.3f} -> {'REJECT' if stat > crit else 'not rejected'}")
    print("    BIP-340 Schnorr signatures: always 64 bytes")
    return res


# ---------- 4. equal-security model ----------


def exp_equal_security() -> dict:
    print(f"\n[4] Equal-security key sizes (MODEL OUTPUT). {PREDICTIONS['equal_security']}")
    rsa128 = equal_security_rsa_bits(128)
    res = {"label": "model output, not measured",
           "ecc_order_bits": 256, "ecc_generic_log2_work": 128.0,
           "rsa_bits_for_128": round(rsa128, 1),
           "nfs_log2_work_at_3072": round(nfs_log2_work(3072), 1),
           "nfs_log2_work_at_2048": round(nfs_log2_work(2048), 1),
           "key_size_ratio_3072_over_256": 12.0,
           "key_size_ratio_model_over_256": round(rsa128 / 256, 1)}
    print(f"    RSA bits for 2^128 under the raw heuristic: {res['rsa_bits_for_128']}; "
          f"heuristic work at 3072 bits 2^{res['nfs_log2_work_at_3072']}, at 2048 bits 2^{res['nfs_log2_work_at_2048']}")
    return res


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "predictions.json").write_text(json.dumps(PREDICTIONS, indent=2) + "\n")
    rng = random.Random(SEED)
    t0 = time.time()
    results = {"seed": SEED}
    results["scalar_mult"] = exp_scalar_mult(rng)
    results["sato_tate"] = exp_sato_tate(rng)
    results["der_length"] = exp_der(rng)
    results["equal_security"] = exp_equal_security()
    results["runtime_seconds"] = round(time.time() - t0, 1)
    (OUT / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    print(f"\nDone in {results['runtime_seconds']} s. Outputs in {OUT}")


if __name__ == "__main__":
    main()
