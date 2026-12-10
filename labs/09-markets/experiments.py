"""Lab 9 experiments: block packing, waiting times, overload, EIP-1559, sandwiches,
auction revenue and the on-spend fee war.

Run from the repo root:

    python3 labs/09-markets/experiments.py

Writes out/predictions.json BEFORE any experiment runs, then CSVs, PNGs and
out/results.json to labs/09-markets/out/. Fixed seed. Simulations and models
only; nothing here is trading advice.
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

from cipherlab.btc.timing import TARGET_SPACING, on_spend_success  # noqa: E402
from cipherlab.markets.amm import Order, Pool, batch_clear, sandwich  # noqa: E402
from cipherlab.markets.auctions import (  # noqa: E402
    SealedBidAuction,
    first_price_revenue,
    open_sniping,
    second_price_revenue,
    seal_bid,
)
from cipherlab.markets.blocks import Tx, build_greedy, build_optimal  # noqa: E402
from cipherlab.markets.costs import auction_revenue, backlog_slope  # noqa: E402
from cipherlab.markets.eip1559 import simulate_demand  # noqa: E402
from cipherlab.markets.feewar import expected_miner_share, expected_profit_share, fee_war_batch  # noqa: E402
from cipherlab.markets.mempool import CAPACITY_VBPS, simulate  # noqa: E402

SEED = 20261210
OUT = Path(__file__).resolve().parent / "out"

# 1. block packing
PACK_MEMPOOLS = 500
PACK_BLOCK = 10_000
PACK_SMALL = dict(n=60, lo=100, hi=400)
PACK_LARGE = dict(n=12, lo=1_000, hi=5_000)
# 2-3. mempool
SIM_BLOCKS = 1_000
SIZE_RANGE = (150, 450)  # mean 300 vB
LOADS = [0.8, 1.2, 1.5]
PARADOX_BLOCKS = 100_000
PARADOX_MOMENTS = 1_000_000
BUCKET_EDGES = (1, 2, 5, 10, 20, 50, 100)
# 4. EIP-1559
GAS_TARGET, TX_GAS, VALUE_MEAN = 15_000_000, 100_000, 20e9
USERS = 400
SHOCK = [USERS] * 100 + [2 * USERS] * 50 + [USERS] * 150
BASE0 = int(VALUE_MEAN * math.log(USERS / (GAS_TARGET / TX_GAS)))
# 5. sandwich
POOL_DEPTH = 1_000_000.0
FEE = 0.003
TRADE_SHARES = [0.001, 0.005, 0.01, 0.02, 0.05]
SLIPPAGES = [0.001, 0.005, 0.01, 0.02, 0.05]
# 6. auctions
AUCTION_N = [2, 5, 10]
AUCTION_TRIALS = 200_000
PROTOCOL_AUCTIONS = 2_000
# 7. fee war
ATTACK_TIMES = {"8.75 min (primed, 70M Toffoli)": 525.0, "11.25 min (primed, 90M Toffoli)": 675.0}
RESPONSE_S = [5, 30, 120, 600]
ONLINE = [0.0, 0.5, 0.9, 1.0]
FEEWAR_TRIALS = 200_000

PREDICTIONS = {
    "packing": "small transactions (100-400 vB in a 10,000 vB block): greedy reaches at least 0.99 of the optimal "
               "fee in the mean and at the 5th percentile; large transactions (1,000-5,000 vB): a gap opens "
               "(no point prediction)",
    "waiting_paradox": {"mean_wait_s": 600, "not": 300,
                        "why": "block arrivals are memoryless, so a random moment waits a full mean interval"},
    "overload": {f"load {lv}": {"arrival_vbps": lv * CAPACITY_VBPS,
                                "slope_vbps": max(0.0, backlog_slope(lv * CAPACITY_VBPS))} for lv in LOADS}
                | {"note": "the simulator stops a block at the first transaction that does not fit, wasting at most "
                           "450 vB per block (0.75 vB/s), so measured slopes may sit slightly above the prediction",
                   "replications": "added after the first run (load 1.5 fitted 922.9 against 833.3 with 958 blocks): "
                                   "10 more runs per overload level, seeds SEED + 100 to SEED + 109, same prediction"},
    "eip1559": {"max_change_per_block": 0.125, "gas_used_returns_to_target": True,
                "equilibrium_base_fee_gwei": {"normal": round(VALUE_MEAN * math.log(USERS / 150) / 1e9, 2),
                                              "doubled": round(VALUE_MEAN * math.log(2 * USERS / 150) / 1e9, 2)},
                "min_blocks_to_climb": math.ceil(math.log(math.log(2 * USERS / 150) / math.log(USERS / 150))
                                                 / math.log(1.125))},
    "sandwich": {"batch_clearing_profit": 0, "note": "0 beyond fees: at f = 0 exactly 0, at f = 0.003 minus the fees",
                 "sequential": "profit rises with slippage tolerance and trade size; 0 at zero tolerance"},
    "auctions": {str(n): round(auction_revenue(n), 4) for n in AUCTION_N}
                | {"open_sniping": "no point prediction"},
    "auctions_replication": "added after the first run, in which the n = 2 first-price CI missed 0.3333 "
                            "(0.3341 [0.3335, 0.3346]): an independent replication with seed SEED + 1, same sizes "
                            "and the same predictions",
    "fee_war": {"model": "exp(-T/600) (1 - 0.001) [(1 - p) + p (1 - exp(-r/600))]",
                "never_responds": {k: round(expected_profit_share(t, 0, 0.0), 4) for k, t in ATTACK_TIMES.items()},
                "grid": {k: {f"r={r}s,p={p}": round(expected_profit_share(t, r, p), 4)
                             for r in RESPONSE_S for p in ONLINE} for k, t in ATTACK_TIMES.items()},
                "label": "model with assumed fees (victim 0.0001 V, attacker 0.001 V)"},
}

BLUE, ORANGE, AQUA, YELLOW, TEXT2 = "#257de0", "#f47230", "#00b894", "#f2a600", "#666666"
PURPLE = "#8e5ccf"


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


def mean_ci(a) -> tuple[float, list[float]]:
    a = np.asarray(a, dtype=float)
    m, h = a.mean(), 1.959964 * a.std(ddof=1) / math.sqrt(len(a))
    return sig(m), [sig(m - h), sig(m + h)]


def wilson(s: int, n: int, z: float = 1.959964):
    p = s / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


# ---------------------------------------------------------------- 1. packing
def exp_packing(rng: np.random.Generator) -> dict:
    print("[1] greedy vs optimal blocks")
    out, ratios = {}, {}
    for name, cfg in [("small", PACK_SMALL), ("large", PACK_LARGE)]:
        r = []
        for _ in range(PACK_MEMPOOLS):
            sizes = rng.integers(cfg["lo"], cfg["hi"] + 1, cfg["n"])
            rates = np.exp(rng.normal(np.log(10), 1.0, cfg["n"]))
            mp = [Tx(str(i), int(s), max(1, int(round(s * fr)))) for i, (s, fr) in enumerate(zip(sizes, rates))]
            g, o = build_greedy(mp, PACK_BLOCK), build_optimal(mp, PACK_BLOCK)
            assert g.vsize <= PACK_BLOCK and o.vsize <= PACK_BLOCK and g.fee <= o.fee
            r.append(g.fee / o.fee)
        r = np.array(r)
        ratios[name] = r
        out[name] = {"mempools": PACK_MEMPOOLS, "mean": sig(r.mean()), "min": sig(r.min()),
                     "p5": sig(np.percentile(r, 5)), "median": sig(np.median(r)),
                     "share_at_least_0.99": sig((r >= 0.99).mean()), "share_exactly_optimal": sig((r == 1).mean())}
        print(f"    {name}: {out[name]}")
    write_csv("packing.csv", ["case", "ratio"], [(k, float(x)) for k, v in ratios.items() for x in v])
    fig, ax = plt.subplots(figsize=(7, 4.2))
    bins = np.linspace(min(ratios["large"].min(), 0.8), 1.0, 41)
    ax.hist(ratios["small"], bins=bins, color=BLUE, alpha=0.8, label="small transactions (100-400 vB)")
    ax.hist(ratios["large"], bins=bins, color=ORANGE, alpha=0.7, label="large transactions (1,000-5,000 vB)")
    ax.axvline(0.99, color=TEXT2, linestyle="--", linewidth=1, label="0.99 prediction")
    ax.set_xlabel("greedy fee / optimal fee (10,000 vB block)")
    ax.set_ylabel("mempools")
    ax.set_title("Greedy packing is near-optimal only when transactions are small")
    style(ax)
    ax.legend(frameon=False, fontsize=8)
    fig.tight_layout()
    fig.savefig(OUT / "packing.png", dpi=150)
    plt.close(fig)
    return out


# ---------------------------------------------------------------- 2. waiting-time paradox
def exp_paradox(rng: np.random.Generator, normal) -> dict:
    print("[2] waiting-time paradox")
    blocks = np.cumsum(rng.exponential(TARGET_SPACING, PARADOX_BLOCKS))
    moments = rng.uniform(0, blocks[-1] * 0.999, PARADOX_MOMENTS)
    k = np.searchsorted(blocks, moments)
    waits = blocks[k] - moments
    prev = np.where(k > 0, blocks[np.maximum(k - 1, 0)], 0.0)
    containing = blocks[k] - prev
    m, ci = mean_ci(waits)
    gaps = np.diff(np.concatenate([[0.0], blocks]))
    top = normal.bucket == normal.bucket.max()
    tw = normal.wait[top & ~np.isnan(normal.wait)]
    m2, ci2 = mean_ci(tw)
    out = {"random_moments": {"n": PARADOX_MOMENTS, "mean_wait_s": m, "ci95": ci,
                              "mean_block_interval_s": sig(gaps.mean()),
                              "mean_interval_containing_moment_s": sig(containing.mean())},
           "simulator_top_bucket": {"n": int(len(tw)), "mean_wait_s": m2, "ci95": ci2,
                                    "share_mined": sig(float((~np.isnan(normal.wait[top])).mean()))}}
    print(f"    {out}")
    return out


# ---------------------------------------------------------------- 3. overload
def exp_overload(sims: dict) -> dict:
    print("[3] overload")
    out = {}
    fig, ax = plt.subplots(figsize=(7, 4.2))
    for (lv, r), col in zip(sims.items(), [AQUA, YELLOW, ORANGE]):
        arrival_vbps = lv * CAPACITY_VBPS
        pred = max(0.0, backlog_slope(arrival_vbps))
        slope = float(np.polyfit(r.block_times, r.backlog, 1)[0])
        observed_arrival = float(r.size.sum() / (SIM_BLOCKS * TARGET_SPACING))
        buckets = {}
        for b in range(len(BUCKET_EDGES) + 1):
            sel = r.bucket == b
            mined = sel & ~np.isnan(r.wait)
            lo = 0 if b == 0 else BUCKET_EDGES[b - 1]
            hi = BUCKET_EDGES[b] if b < len(BUCKET_EDGES) else None
            label = f"{lo}+" if hi is None else f"{lo}-{hi}"
            buckets[label] = {"txs": int(sel.sum()), "share_mined": sig(float(mined.sum() / max(sel.sum(), 1))),
                              "mean_wait_s": sig(float(np.nanmean(r.wait[mined]))) if mined.any() else None}
        out[f"load {lv}"] = {"arrival_vbps_target": sig(arrival_vbps), "arrival_vbps_realised": sig(observed_arrival),
                             "predicted_slope_vbps": sig(pred),
                             "predicted_slope_from_realised_arrivals": sig(max(0.0, backlog_slope(observed_arrival))),
                             "fitted_slope_vbps": sig(slope), "blocks": int(len(r.block_times)),
                             "slope_from_realised_arrivals_and_blocks": sig(
                                 observed_arrival - r.mined_vbytes.sum() / (SIM_BLOCKS * TARGET_SPACING)),
                             "mean_block_fill_vb": sig(float(r.mined_vbytes.mean())),
                             "final_backlog_vb": sig(float(r.backlog[-1])), "by_feerate_bucket_sat_per_vb": buckets}
        print(f"    load {lv}: slope {slope:.1f} vs {pred:.1f} predicted; fill {r.mined_vbytes.mean():.0f}")
        ax.plot(r.block_times / 3600, r.backlog / 1e6, color=col, label=f"load {lv}: fitted {slope:.0f} vB/s, "
                                                                          f"predicted {pred:.0f}")
    ax.set_xlabel("hours")
    ax.set_ylabel("backlog (million vB)")
    ax.set_title("Backlog grows linearly once arrivals exceed 1,666.7 vB/s")
    style(ax)
    ax.legend(frameon=False, fontsize=8)
    fig.tight_layout()
    fig.savefig(OUT / "backlog.png", dpi=150)
    plt.close(fig)
    rows = [[lv, k, v["txs"], v["share_mined"], v["mean_wait_s"]] for lv, d in out.items()
            for k, v in d["by_feerate_bucket_sat_per_vb"].items()]
    write_csv("waits_by_bucket.csv", ["load", "bucket_sat_per_vb", "txs", "share_mined", "mean_wait_s"], rows)
    return out


def exp_overload_reps(reps: int = 10) -> dict:
    """Added after the first run: the single-run slope at load 1.5 sat 90 vB/s above the prediction, with 958
    blocks instead of about 1,000. Repeat each overload level with seeds SEED + 100 + i."""
    print("[3b] overload replications (added after the first run)")
    out = {}
    for lv in LOADS[1:]:
        slopes, blocks = [], []
        for i in range(reps):
            r = simulate(np.random.default_rng(SEED + 100 + i), SIM_BLOCKS * TARGET_SPACING,
                         lv * CAPACITY_VBPS / np.mean(SIZE_RANGE), SIZE_RANGE, None, BUCKET_EDGES)
            slopes.append(float(np.polyfit(r.block_times, r.backlog, 1)[0]))
            blocks.append(len(r.block_times))
        m = float(np.mean(slopes))
        h = 2.262157 * float(np.std(slopes, ddof=1)) / math.sqrt(reps)  # t quantile, 9 degrees of freedom
        m, ci = sig(m), [sig(m - h), sig(m + h)]
        pred = backlog_slope(lv * CAPACITY_VBPS)
        out[f"load {lv}"] = {"runs": reps, "mean_slope_vbps": m, "ci95": ci, "predicted": sig(pred),
                             "in_ci": ci[0] <= pred <= ci[1], "slope_sd": sig(float(np.std(slopes, ddof=1))),
                             "blocks_min_max": [min(blocks), max(blocks)]}
        print(f"    load {lv}: {out[f'load {lv}']}")
    return out


# ---------------------------------------------------------------- 4. EIP-1559
def exp_eip1559(rng: np.random.Generator) -> dict:
    print("[4] EIP-1559 demand shock")
    fees, used = simulate_demand(rng, SHOCK, BASE0, GAS_TARGET, TX_GAS, VALUE_MEAN)
    ratio = fees[1:] / fees[:-1]
    roll = np.convolve(used, np.ones(10) / 10, mode="valid")  # roll[i] = mean of used[i..i+9]

    def back_to_target(start):
        for i in range(start, len(roll)):
            if abs(roll[i] / GAS_TARGET - 1) <= 0.05:
                return int(i + 9 - start + 1)  # blocks from start until the 10-block window ending there
        return None

    out = {"base_fee0_gwei": sig(BASE0 / 1e9), "peak_base_fee_gwei": sig(fees.max() / 1e9),
           "peak_block": int(fees.argmax()),
           "mean_base_fee_gwei_last_25_of_shock": sig(fees[125:150].mean() / 1e9),
           "mean_base_fee_gwei_last_50": sig(fees[-50:].mean() / 1e9),
           "largest_rise": sig(ratio.max() - 1), "largest_fall": sig(1 - ratio.min()),
           "blocks_at_max_rise": int((ratio >= 1.125 - 1e-12).sum()),
           "blocks_to_target_after_shock_start": back_to_target(100),
           "blocks_to_target_after_shock_end": back_to_target(150),
           "mean_gas_used_over_target": {"before": sig(used[50:100].mean() / GAS_TARGET),
                                         "shock_first_5": sig(used[100:105].mean() / GAS_TARGET),
                                         "shock_last_25": sig(used[125:150].mean() / GAS_TARGET),
                                         "after_first_5": sig(used[150:155].mean() / GAS_TARGET),
                                         "last_50": sig(used[-50:].mean() / GAS_TARGET)}}
    print(f"    {out}")
    write_csv("eip1559.csv", ["block", "users_mean", "base_fee_wei", "gas_used"],
              [(i, SHOCK[i], int(fees[i]), int(used[i])) for i in range(len(SHOCK))])
    fig, (a1, a2) = plt.subplots(2, 1, figsize=(7, 5.5), sharex=True)
    a1.plot(fees / 1e9, color=BLUE, label="base fee")
    a1.axvspan(100, 150, color=YELLOW, alpha=0.15, label="demand doubled")
    a1.set_ylabel("gwei")
    a1.set_title("EIP-1559 base fee under a 50-block demand shock (toy demand)")
    a2.plot(used / GAS_TARGET, color=ORANGE, linewidth=0.8, label="gas used / target")
    a2.axhline(1, color=TEXT2, linestyle="--", linewidth=1, label="target")
    a2.axvspan(100, 150, color=YELLOW, alpha=0.15)
    a2.set_ylabel("gas used / target")
    a2.set_xlabel("block")
    for a in (a1, a2):
        style(a)
        a.legend(frameon=False, fontsize=8)
    fig.tight_layout()
    fig.savefig(OUT / "eip1559.png", dpi=150)
    plt.close(fig)
    return out


# ---------------------------------------------------------------- 5. sandwich
def _batch_attack_profit(f: float, victim_dx: float, a: float) -> tuple[float, float, float]:
    """Attacker submits the sequential front-run a (x -> y) and a sell of the y it expected, in one batch.
    Returns (attacker profit valued at the clearing price, fees paid by the attacker, victim output)."""
    y_s = Pool(POOL_DEPTH, POOL_DEPTH, f).swap_x(a)
    pool = Pool(POOL_DEPTH, POOL_DEPTH, f)
    p, fills = batch_clear(pool, [Order("victim", "x", victim_dx), Order("attacker", "x", a),
                                  Order("attacker", "y", y_s)])
    gx, gy = fills["attacker"]
    profit = (gx + gy / p) - (a + y_s / p)
    fees = f * (a + y_s / p)
    return profit, fees, fills["victim"][1]


def exp_sandwich() -> dict:
    print("[5] sandwich economics")
    grid, rows = [], []
    profit_pct = np.zeros((len(TRADE_SHARES), len(SLIPPAGES)))
    worst_batch = {"f=0.003": -float("inf"), "f=0": -float("inf")}
    lowest_batch = 0.0
    max_abs_batch_profit_plus_fees = 0.0
    for i, share in enumerate(TRADE_SHARES):
        vdx = share * POOL_DEPTH
        for j, s in enumerate(SLIPPAGES):
            pool = Pool(POOL_DEPTH, POOL_DEPTH, FEE)
            alone = pool.copy().swap_x(vdx)
            r = sandwich(pool, vdx, alone * (1 - s), 100 * POOL_DEPTH)
            bp, bfees, _ = _batch_attack_profit(FEE, vdx, r.front_dx) if r.front_dx > 0 else (0.0, 0.0, 0.0)
            bp0, _, v0 = _batch_attack_profit(0.0, vdx, r.front_dx) if r.front_dx > 0 else (0.0, 0.0, 0.0)
            worst_batch["f=0.003"] = max(worst_batch["f=0.003"], bp)
            lowest_batch = min(lowest_batch, bp)
            worst_batch["f=0"] = max(worst_batch["f=0"], bp0)
            max_abs_batch_profit_plus_fees = max(max_abs_batch_profit_plus_fees, abs(bp + bfees))
            pct = 100 * r.profit / vdx
            profit_pct[i, j] = pct
            cell = {"trade_share": share, "slippage": s, "front_run_x": sig(r.front_dx), "profit_x": sig(r.profit),
                    "profit_pct_of_trade": sig(pct), "victim_loss_y": sig(r.victim_loss),
                    "victim_loss_pct": sig(100 * r.victim_loss / alone),
                    "batch_profit_x_f0003": sig(bp), "batch_profit_x_f0": sig(bp0)}
            grid.append(cell)
            rows.append(list(cell.values()))
    write_csv("sandwich.csv", list(grid[0].keys()), rows)
    out = {"pool": {"x": POOL_DEPTH, "y": POOL_DEPTH, "fee": FEE}, "grid": grid,
           "batch_max_attacker_profit": {k: sig(v) for k, v in worst_batch.items()},
           "batch_max_abs_profit_plus_fees": sig(max_abs_batch_profit_plus_fees),
           "batch_lowest_profit_x_f0003": sig(lowest_batch),
           "cells_with_profitable_sandwich": sum(c["profit_x"] > 0 for c in grid),
           "zero_slippage_profit": sig(sandwich(Pool(POOL_DEPTH, POOL_DEPTH, FEE), 0.01 * POOL_DEPTH,
                                                Pool(POOL_DEPTH, POOL_DEPTH, FEE).swap_x(0.01 * POOL_DEPTH),
                                                100 * POOL_DEPTH).profit)}
    for c in grid:
        if c["trade_share"] in (0.01, 0.05) and c["slippage"] in (0.001, 0.01, 0.05):
            print(f"    trade {c['trade_share']}, slippage {c['slippage']}: profit {c['profit_pct_of_trade']}% "
                  f"of trade, victim loss {c['victim_loss_pct']}%")
    print(f"    batch: {out['batch_max_attacker_profit']}, |profit + fees| <= {out['batch_max_abs_profit_plus_fees']}")
    fig, ax = plt.subplots(figsize=(6.5, 4.8))
    im = ax.imshow(profit_pct, cmap="Blues", origin="lower")
    ax.set_xticks(range(len(SLIPPAGES)), [f"{100 * s:g}%" for s in SLIPPAGES])
    ax.set_yticks(range(len(TRADE_SHARES)), [f"{100 * s:g}%" for s in TRADE_SHARES])
    for i in range(len(TRADE_SHARES)):
        for j in range(len(SLIPPAGES)):
            v = profit_pct[i, j]
            ax.text(j, i, f"{v:.2f}", ha="center", va="center", fontsize=8,
                    color="white" if v > profit_pct.max() * 0.6 else "black")
    ax.set_xlabel("victim slippage tolerance")
    ax.set_ylabel("victim trade (share of pool depth)")
    ax.set_title("Sandwich profit, % of victim trade (f = 0.3%); batch clearing: 0", fontsize=10)
    fig.colorbar(im, ax=ax, label="profit, % of victim trade")
    fig.tight_layout()
    fig.savefig(OUT / "sandwich_heatmap.png", dpi=150)
    plt.close(fig)
    return out


# ---------------------------------------------------------------- 6. auctions
def exp_auctions(rng: np.random.Generator, label: str = "[6] auction revenue") -> dict:
    print(label)
    out = {}
    for n in AUCTION_N:
        fp = first_price_revenue(rng, n, AUCTION_TRIALS)
        sp = second_price_revenue(rng, n, AUCTION_TRIALS)
        rev, won = open_sniping(rng, n, AUCTION_TRIALS)
        pred = auction_revenue(n)
        m1, c1 = mean_ci(fp)
        m2, c2 = mean_ci(sp)
        m3, c3 = mean_ci(rev)
        lo, hi = wilson(int(won.sum()), AUCTION_TRIALS)
        out[f"n={n}"] = {"predicted": sig(pred), "first_price": m1, "first_price_ci95": c1,
                         "first_in_ci": c1[0] <= pred <= c1[1],
                         "second_price": m2, "second_price_ci95": c2, "second_in_ci": c2[0] <= pred <= c2[1],
                         "open_sniping_revenue": m3, "open_sniping_ci95": c3,
                         "sniper_win_rate": sig(won.mean()), "sniper_win_ci95": [sig(lo), sig(hi)],
                         "fair_share_1_over_n": sig(1 / n)}
        print(f"    n={n}: {out[f'n={n}']}")
    # The same rule through the commit-reveal protocol objects (real salted SHA-256 commitments).
    vals = rng.random((PROTOCOL_AUCTIONS, 5))
    proto, direct = [], []
    for row in vals:
        a = SealedBidAuction(rule="second")
        salts = {}
        for i, v in enumerate(row):
            c, salts[i] = seal_bid(float(v))
            a.commit(f"b{i}", c)
        a.start_reveal()
        for i, v in enumerate(row):
            assert a.reveal(f"b{i}", float(v), salts[i])
        proto.append(a.close()[1])
        direct.append(float(np.sort(row)[-2]))
    m, c = mean_ci(proto)
    out["protocol_n5_second_price"] = {"auctions": PROTOCOL_AUCTIONS, "mean_revenue": m, "ci95": c,
                                       "identical_to_direct": bool(np.allclose(proto, direct, atol=1e-11))}
    print(f"    protocol run: {out['protocol_n5_second_price']}")
    fig, ax = plt.subplots(figsize=(7, 4.2))
    xs = np.arange(len(AUCTION_N))
    for k, (key, col, lab) in enumerate([("first_price", BLUE, "sealed first-price"),
                                         ("second_price", AQUA, "sealed second-price"),
                                         ("open_sniping_revenue", ORANGE, "open, last mover snipes")]):
        vals_ = [out[f"n={n}"][key] for n in AUCTION_N]
        ax.bar(xs + (k - 1) * 0.26, vals_, width=0.26, color=col, label=lab)
    ax.plot(xs, [auction_revenue(n) for n in AUCTION_N], "k_", markersize=30, mew=2, label="(n - 1)/(n + 1)")
    ax.set_xticks(xs, [f"n = {n}" for n in AUCTION_N])
    ax.set_ylabel("mean revenue (values uniform on [0, 1])")
    ax.set_ylim(0, 1.05)
    ax.set_title("Revenue equivalence holds for sealed bids; sniping lowers revenue")
    style(ax)
    ax.legend(frameon=False, fontsize=8)
    fig.tight_layout()
    fig.savefig(OUT / "auctions.png", dpi=150)
    plt.close(fig)
    return out


# ---------------------------------------------------------------- 7. fee war
def exp_feewar(rng: np.random.Generator) -> dict:
    print("[7] on-spend fee war (model)")
    out = {"label": "model; fees and response times are assumptions", "cells": []}
    rows = []
    for name, T in ATTACK_TIMES.items():
        out[name] = {"on_spend_success": sig(on_spend_success(T, TARGET_SPACING)),
                     "never_responds_profit": sig(expected_profit_share(T, 0, 0.0)),
                     "never_responds_profit_given_a_chance": 0.999}
        for r in RESPONSE_S:
            for p in ONLINE:
                o = fee_war_batch(rng, FEEWAR_TRIALS, T, r, p)
                m, ci = mean_ci(o["profit"])
                pred = expected_profit_share(T, r, p)
                miner = float(o["miner"].mean())
                cell = {"attack": name, "response_s": r, "online": p, "predicted_profit": sig(pred),
                        "profit": m, "ci95": ci, "in_ci": ci[0] <= pred <= ci[1],
                        "miner_share": sig(miner), "predicted_miner": sig(expected_miner_share(T, r, p)),
                        "victim_keeps": sig(float(o["victim"].mean()))}
                out["cells"].append(cell)
                rows.append(list(cell.values()))
    write_csv("feewar.csv", list(out["cells"][0].keys()), rows)
    out["cells_in_ci"] = sum(c["in_ci"] for c in out["cells"])
    out["cells_total"] = len(out["cells"])
    for c in out["cells"]:
        if c["response_s"] in (5, 600) and c["online"] in (0.0, 0.9, 1.0):
            print(f"    {c['attack'][:9]} r={c['response_s']} p={c['online']}: profit {c['profit']} "
                  f"(pred {c['predicted_profit']}), miner {c['miner_share']}")
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.3), sharey=True)
    rs = np.linspace(1, 600, 200)
    for ax, (name, T) in zip(axes, ATTACK_TIMES.items()):
        for p, col in zip(ONLINE, [ORANGE, YELLOW, BLUE, AQUA]):
            ax.plot(rs, [expected_profit_share(T, r, p) for r in rs], color=col, label=f"victim online {p:g}")
            pts = [c for c in out["cells"] if c["attack"] == name and c["online"] == p]
            ax.plot([c["response_s"] for c in pts], [c["profit"] for c in pts], "o", color=col, ms=4)
        ax.set_xscale("log")
        ax.set_xlabel("victim response time (s, log)")
        ax.set_title(f"attack time {name.split(' (')[0]} (model)", fontsize=10)
        style(ax)
    axes[0].set_ylabel("attacker's expected profit, share of V")
    axes[0].set_ylim(0, 0.55)
    axes[0].legend(frameon=False, fontsize=8, ncol=2, loc="upper left")
    fig.suptitle("On-spend fee war: a watching victim hands V to the miner instead (lines: model, dots: simulated)",
                 fontsize=10)
    fig.tight_layout()
    fig.savefig(OUT / "feewar.png", dpi=150)
    plt.close(fig)
    return out


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "predictions.json").write_text(json.dumps(PREDICTIONS, indent=2) + "\n")
    rng = np.random.default_rng(SEED)
    t0 = time.time()
    results = {"seed": SEED}
    results["packing"] = exp_packing(rng)
    sims = {lv: simulate(rng, SIM_BLOCKS * TARGET_SPACING, lv * CAPACITY_VBPS / np.mean(SIZE_RANGE),
                         SIZE_RANGE, None, BUCKET_EDGES) for lv in LOADS}
    results["waiting_paradox"] = exp_paradox(rng, sims[LOADS[0]])
    results["overload"] = exp_overload(sims)
    results["overload_replications"] = exp_overload_reps()
    results["eip1559"] = exp_eip1559(rng)
    results["sandwich"] = exp_sandwich()
    results["auctions"] = exp_auctions(rng)
    results["auctions_replication"] = {k: v for k, v in exp_auctions(
        np.random.default_rng(SEED + 1), "[6b] auction replication, seed + 1 (added after the first run)").items()
        if k.startswith("n=")}
    results["fee_war"] = exp_feewar(rng)
    results["runtime_seconds"] = round(time.time() - t0, 1)
    (OUT / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    print(f"\nDone in {results['runtime_seconds']} s. Outputs in {OUT}")


if __name__ == "__main__":
    main()
