"""Lab 8 experiments: sizes, the Winternitz trade-off, LWE decryption failure,
Lamport and WOTS key reuse, and the Bitcoin migration block-space model.

Run from the repo root:

    python3 labs/08-post-quantum/experiments.py

Writes out/predictions.json BEFORE any experiment runs, then CSVs, PNGs and
out/results.json to labs/08-post-quantum/out/. Fixed seed.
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

from cipherlab.pq import lwe  # noqa: E402
from cipherlab.pq.costs import (  # noqa: E402
    PQ_SIZES,
    lamport_forge_prob,
    migration_days,
    migration_tx_vbytes,
    migration_tx_weight,
    wots_len,
    wots_sig_bytes,
    xmss_sig_bytes,
)
from cipherlab.pq.merkle_sig import MerkleSigner, verify  # noqa: E402
from cipherlab.pq.ots import (  # noqa: E402
    HashCounter,
    lamport_keygen,
    lamport_sign,
    lamport_verify,
    wots_digits,
    wots_forge_from_signatures,
    wots_keygen,
    wots_lengths,
    wots_sign,
    wots_verify,
)

SEED = 20261206
OUT = Path(__file__).resolve().parent / "out"

WS = [4, 16, 256]
TRADEOFF_KEYS, TRADEOFF_MSGS = 20, 10
LWE_B = [4, 8, 16]
LWE_TRIALS = 200_000
LAMPORT_Q = [6, 8, 10]
LAMPORT_TRIALS = 100_000
WOTS_REUSE_Q = [2, 4]
WOTS_REUSE_TRIALS = 20_000_000
WOTS_CONTEXT_Q = [8, 16]
WOTS_CONTEXT_TRIALS = 200_000
UTXO_SCENARIOS = [50_000_000, 100_000_000, 200_000_000]
SHARES = [1.0, 0.5, 0.25]
MIGRATION_SCHEMES = {  # name: (signature bytes, public key bytes in the witness)
    "Schnorr (Taproot key path)": (64, 0),
    "Falcon, signature only": (1280, 0),
    "ML-DSA-44": (2420, 1312),
    "ML-DSA-65": (3309, 1952),
    "SLH-DSA-SHA2-128s": (7856, 32),
}


def wots_nochecksum_reuse(q: int, w: int = 16, n_digits: int = 64) -> float:
    """Without a checksum, each digit is independent and uniform: a target digit d is forgeable
    if some signature revealed a digit <= d."""
    per_digit = sum((1 - ((w - 1 - d) / w) ** q) / w for d in range(w))
    return per_digit**n_digits


PREDICTIONS = {
    "sizes": {
        "lamport": {"sig": 8192, "pk": 16384},
        "wots": {str(w): {"chains": wots_len(32, w), "sig": wots_sig_bytes(32, w)} for w in WS},
        "xmss_h10_w16": xmss_sig_bytes(10),
        "migration_vbytes": {k: migration_tx_vbytes(*v) for k, v in MIGRATION_SCHEMES.items()},
        "prompt_checks": {"taproot": 111, "ml_dsa_44": "about 1029", "slh_dsa_128s": "about 2068"},
    },
    "winternitz": {
        str(w): {"keygen": wots_len(32, w) * (w - 1), "sign_plus_verify": wots_len(32, w) * (w - 1),
                 "sign_mean": f"about half: {wots_len(32, w) * (w - 1) / 2}",
                 "sign_message_digits_mean": wots_lengths(w)[0] * (w - 1) / 2}
        for w in WS
    },
    "lwe": {"params": {"n": lwe.N_DIM, "q": lwe.Q, "m": lwe.M_SAMPLES, "noise": "uniform on [-B, B]"}}
           | {f"B={b}": lwe.failure_probability(b) for b in LWE_B},
    "lamport_reuse": {str(q): lamport_forge_prob(q) for q in [4] + LAMPORT_Q},
    "wots_reuse": {
        "no_checksum_exact": {str(q): wots_nochecksum_reuse(q) for q in WOTS_REUSE_Q + WOTS_CONTEXT_Q},
        "with_checksum": "no closed form here; a development pilot measured 0 of 2,000,000 at q = 2 and "
                         "5 of 2,000,000 at q = 4; expected far below the no-checksum figures",
    },
    "migration": "model: days = UTXOs x vbytes / (1,000,000 x share x 144); computed, not simulated",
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


def wilson(s: int, n: int, z: float = 1.959964):
    p = s / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), c + h


def sig(x: float) -> float:
    return float(f"{x:.4g}")


# ---------------------------------------------------------------- 1. sizes
def exp_sizes(rng: random.Random) -> dict:
    print("[1] sizes")
    key = lamport_keygen(rng)
    s = lamport_sign(key, b"size check")
    assert lamport_verify(key.public, b"size check", s)
    out = {"lamport": {"sig": sum(map(len, s)), "pk": sum(len(a) + len(b) for a, b in key.public)}}
    out["wots"] = {}
    for w in WS:
        k = wots_keygen(w, rng)
        m = rng.randbytes(32)
        sg = wots_sign(k, m)
        assert wots_verify(k.public, m, sg, w)
        out["wots"][str(w)] = {"chains": len(sg), "sig": sum(map(len, sg))}
    t = time.time()
    signer = MerkleSigner(10, 16, rng)
    xs = signer.sign(b"size check")
    assert verify(signer.root, b"size check", xs, 10)
    out["xmss_h10_w16"] = len(xs.serialize())
    out["xmss_h10_keygen_hashes"] = signer.counter["keygen"]
    out["xmss_h10_keygen_seconds"] = round(time.time() - t, 1)
    out["migration"] = {k: {"weight": migration_tx_weight(*v), "vbytes": migration_tx_vbytes(*v),
                            "vsize_ceil": math.ceil(migration_tx_vbytes(*v))}
                        for k, v in MIGRATION_SCHEMES.items()}
    out["standard_sizes"] = {k: {kk: vv for kk, vv in v.items()} for k, v in PQ_SIZES.items()}
    print(f"    lamport {out['lamport']}, wots {out['wots']}, xmss h=10 {out['xmss_h10_w16']} B")
    for k, v in out["migration"].items():
        print(f"    {k}: weight {v['weight']}, {v['vbytes']} vB")
    return out


# ---------------------------------------------------------------- 2. Winternitz trade-off
def exp_winternitz(rng: random.Random) -> dict:
    print("[2] Winternitz trade-off")
    out, rows = {}, []
    for w in WS:
        keygen, sign, ver, msg_part = [], [], [], []
        l1 = wots_lengths(w)[0]
        for _ in range(TRADEOFF_KEYS):
            c = HashCounter()
            k = wots_keygen(w, rng, c)
            keygen.append(c["keygen"])
            for _ in range(TRADEOFF_MSGS):
                c2 = HashCounter()
                m = rng.randbytes(32)
                sg = wots_sign(k, m, c2)
                assert wots_verify(k.public, m, sg, w, c2)
                sign.append(c2["sign"])
                ver.append(c2["verify"])
                msg_part.append(sum(wots_digits(m, w)[:l1]))
        sv = {a + b for a, b in zip(sign, ver)}
        out[str(w)] = {"sig_bytes": wots_sig_bytes(32, w), "keygen": sorted(set(keygen)),
                       "sign_plus_verify": sorted(sv), "sign_mean": sig(float(np.mean(sign))),
                       "sign_message_digits_mean": sig(float(np.mean(msg_part))),
                       "verify_mean": sig(float(np.mean(ver))), "signatures": len(sign),
                       "sign_share_of_chain_work": sig(float(np.mean(sign)) / (wots_len(32, w) * (w - 1)))}
        rows.append([w, wots_sig_bytes(32, w), keygen[0], out[str(w)]["sign_mean"], out[str(w)]["verify_mean"]])
        print(f"    w={w}: {out[str(w)]}")
    out["lamport"] = {"sig_bytes": 8192, "keygen": 512, "sign": 0, "verify": 256,
                      "note": "plus one message hash in sign and verify, not counted"}
    write_csv("winternitz.csv", ["w", "sig_bytes", "keygen_hashes", "sign_mean", "verify_mean"], rows)

    fig, ax = plt.subplots(figsize=(7, 4.5))
    xs = [8192] + [wots_sig_bytes(32, w) for w in WS]
    labels = ["Lamport"] + [f"WOTS w={w}" for w in WS]
    kg = [512] + [out[str(w)]["keygen"][0] for w in WS]
    sv = [256] + [out[str(w)]["sign_plus_verify"][0] for w in WS]
    ax.plot(xs, kg, "o-", color=BLUE, label="key generation hashes")
    ax.plot(xs, sv, "s--", color=ORANGE, label="sign + verify hashes (equals key generation for WOTS)")
    ax.plot(xs[1:], [out[str(w)]["sign_mean"] for w in WS], "^:", color=AQUA, label="sign alone, mean (WOTS)")
    for x, y, lab in zip(xs, kg, labels):
        ax.annotate(lab, (x, y), textcoords="offset points", xytext=(6, 6), fontsize=8, color=TEXT2)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("signature size (bytes, log scale)")
    ax.set_ylabel("SHA-256 calls per key / per signature (log)")
    ax.set_title("Smaller hash-based signatures cost more hashing")
    style(ax)
    ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(OUT / "winternitz_tradeoff.png", dpi=150)
    plt.close(fig)
    return out


# ---------------------------------------------------------------- 3. LWE failure
def exp_lwe(nrng: np.random.Generator) -> dict:
    print("[3] LWE decryption failure")
    n, q, m = lwe.N_DIM, lwe.Q, lwe.M_SAMPLES
    out = {"params": {"n": n, "q": q, "m": m}}
    chunk = 5000
    for b in LWE_B:
        fails = 0
        for start in range(0, LWE_TRIALS, chunk):
            t = min(chunk, LWE_TRIALS - start)
            s = nrng.integers(0, q, (t, n))
            A = nrng.integers(0, q, (t, m, n))
            e = nrng.integers(-b, b + 1, (t, m))
            bvec = (np.einsum("tmn,tn->tm", A, s) + e) % q
            mask = nrng.integers(0, 2, (t, m))
            bit = nrng.integers(0, 2, t)
            u = np.einsum("tm,tmn->tn", mask, A) % q
            v = ((mask * bvec).sum(1) + bit * (q // 2)) % q
            x = (v - (u * s).sum(1)) % q
            dec = ((4 * x >= q) & (4 * x < 3 * q)).astype(int)
            fails += int((dec != bit).sum())
        lo, hi = wilson(fails, LWE_TRIALS)
        pred = lwe.failure_probability(b)
        out[f"B={b}"] = {"predicted": sig(pred), "failures": fails, "trials": LWE_TRIALS,
                         "rate": sig(fails / LWE_TRIALS), "ci95": [sig(lo), sig(hi)],
                         "predicted_in_ci": lo <= pred <= hi}
        print(f"    B={b}: {out[f'B={b}']}")
    return out


# ---------------------------------------------------------------- 4. Lamport reuse
def _digest_bits(prefix: str, count: int) -> np.ndarray:
    raw = b"".join(hashlib.sha256(f"{prefix}{i}".encode()).digest() for i in range(count))
    return np.unpackbits(np.frombuffer(raw, dtype=np.uint8)).reshape(count, 256)


def exp_lamport(rng: random.Random) -> dict:
    print("[4] Lamport key reuse")
    out = {"q=4": {"predicted": sig(lamport_forge_prob(4)), "note": "computed only"}}
    tag = rng.getrandbits(64)
    for q in LAMPORT_Q:
        hits = 0
        chunk = 10_000
        for start in range(0, LAMPORT_TRIALS, chunk):
            t = min(chunk, LAMPORT_TRIALS - start)
            bits = _digest_bits(f"{tag}-q{q}-{start}-", t * (q + 1)).reshape(t, q + 1, 256)
            signed, target = bits[:, :q, :], bits[:, q, :]
            covered = (signed == target[:, None, :]).any(axis=1).all(axis=1)
            hits += int(covered.sum())
        lo, hi = wilson(hits, LAMPORT_TRIALS)
        pred = lamport_forge_prob(q)
        out[f"q={q}"] = {"predicted": sig(pred), "forgeable": hits, "trials": LAMPORT_TRIALS,
                         "rate": sig(hits / LAMPORT_TRIALS), "ci95": [sig(lo), sig(hi)],
                         "predicted_in_ci": lo <= pred <= hi}
        print(f"    q={q}: {out[f'q={q}']}")
    # End to end: one real key, 8 signatures, then forge the first covered target.
    key = lamport_keygen(rng)
    msgs = [f"payment {i}".encode() for i in range(8)]
    leaked = {}
    for mm in msgs:
        d = np.unpackbits(np.frombuffer(hashlib.sha256(mm).digest(), dtype=np.uint8))
        for i, (s_, b_) in enumerate(zip(lamport_sign(key, mm), d)):
            leaked[(i, int(b_))] = s_
    for k in range(1000):
        target = f"attacker message {k}".encode()
        d = np.unpackbits(np.frombuffer(hashlib.sha256(target).digest(), dtype=np.uint8))
        if all((i, int(b_)) in leaked for i, b_ in enumerate(d)):
            forged = [leaked[(i, int(b_))] for i, b_ in enumerate(d)]
            out["end_to_end_q8"] = {"candidates_tried": k + 1, "forgery_verifies": lamport_verify(key.public, target, forged)}
            break
    print(f"    end to end: {out.get('end_to_end_q8')}")
    return out


# ---------------------------------------------------------------- 5. WOTS reuse
def _digits16(msgs: np.ndarray) -> np.ndarray:
    """Vectorized wots_digits(., 16): 64 nibbles, then a 3-digit base-16 checksum of sum(15 - d)."""
    d = np.empty((msgs.shape[0], 67), dtype=np.int16)
    d[:, 0:64:2] = msgs >> 4
    d[:, 1:64:2] = msgs & 15
    c = (15 - d[:, :64]).sum(1)
    d[:, 64], d[:, 65], d[:, 66] = (c >> 8) & 15, (c >> 4) & 15, c & 15
    return d


def exp_wots_reuse(rng: random.Random, nrng: np.random.Generator) -> dict:
    print("[5] WOTS key reuse (w = 16)")
    probe = nrng.integers(0, 256, (50, 32), dtype=np.uint8)
    assert all(list(_digits16(probe)[i]) == wots_digits(bytes(probe[i]), 16) for i in range(50))
    out = {}
    for q in WOTS_REUSE_Q + WOTS_CONTEXT_Q:
        trials = WOTS_REUSE_TRIALS if q in WOTS_REUSE_Q else WOTS_CONTEXT_TRIALS
        chunk = 500_000 if q <= 4 else 100_000
        hit_cs = hit_nc = 0
        for start in range(0, trials, chunk):
            t = min(chunk, trials - start)
            signed = _digits16(nrng.integers(0, 256, (t * q, 32), dtype=np.uint8)).reshape(t, q, 67)
            target = _digits16(nrng.integers(0, 256, (t, 32), dtype=np.uint8))
            low = signed.min(axis=1)
            ok = target >= low
            nc = ok[:, :64].all(1)
            cs = nc & ok[:, 64:].all(1)
            hit_nc += int(nc.sum())
            hit_cs += int(cs.sum())
        lo, hi = wilson(hit_cs, trials)
        lo_nc, hi_nc = wilson(hit_nc, trials)
        out[f"q={q}"] = {"trials": trials, "with_checksum": hit_cs, "rate": sig(hit_cs / trials),
                         "ci95": [sig(lo), sig(hi)],
                         "no_checksum": hit_nc, "no_checksum_rate": sig(hit_nc / trials),
                         "no_checksum_ci95": [sig(lo_nc), sig(hi_nc)],
                         "no_checksum_predicted": sig(wots_nochecksum_reuse(q)),
                         "no_checksum_predicted_in_ci": lo_nc <= wots_nochecksum_reuse(q) <= hi_nc,
                         "role": "main" if q in WOTS_REUSE_Q else "context"}
        print(f"    q={q}: {out[f'q={q}']}")
    # End to end with real keys at q = 8 (forgeable often enough to find quickly): sign q random
    # messages, look for a forgeable target, forge it from the signatures, verify.
    for q in WOTS_CONTEXT_Q[:1]:
        key = wots_keygen(16, rng)
        found = None
        for attempt in range(1, 20_001):
            msgs = [rng.randbytes(32) for _ in range(q)]
            tgt = rng.randbytes(32)
            dm = [wots_digits(mm, 16) for mm in msgs]
            dt = wots_digits(tgt, 16)
            if all(dt[i] >= min(d[i] for d in dm) for i in range(67)):
                sigs = [(mm, wots_sign(key, mm)) for mm in msgs]
                forged = wots_forge_from_signatures(sigs, tgt, 16)
                found = {"q": q, "attempts": attempt, "forgery_verifies": wots_verify(key.public, tgt, forged, 16)}
                break
        out["end_to_end"] = found or {"q": q, "attempts": 20_000, "forgery_verifies": None,
                                      "note": "no forgeable target among the attempts"}
        print(f"    end to end: {out['end_to_end']}")
    return out


# ---------------------------------------------------------------- 6. migration model
def exp_migration() -> dict:
    print("[6] migration model")
    out = {"model": "1-in-1-out segwit transaction; days = UTXOs x vbytes / (1,000,000 x share x 144)",
           "label": "model, not measurement; UTXO counts are scenarios", "rows": []}
    rows = []
    for name, (sb, pb) in MIGRATION_SCHEMES.items():
        vb = migration_tx_vbytes(sb, pb)
        for n in UTXO_SCENARIOS:
            for share in SHARES:
                d = migration_days(n, vb, block_share=share)
                rows.append([name, sb, pb, vb, n, share, round(d, 1)])
                out["rows"].append({"scheme": name, "vbytes": vb, "utxos": n, "share": share, "days": round(d, 1)})
    write_csv("migration.csv", ["scheme", "sig_bytes", "pk_bytes", "vbytes", "utxos", "block_share", "days"], rows)
    for r in out["rows"]:
        if r["utxos"] == 100_000_000:
            print(f"    {r['scheme']}: {r['vbytes']} vB, share {r['share']}: {r['days']} days")

    fig, axes = plt.subplots(1, 2, figsize=(11, 4.5), sharey=True)
    colors = [BLUE, YELLOW, ORANGE, PURPLE, AQUA]
    grid = np.linspace(UTXO_SCENARIOS[0], UTXO_SCENARIOS[-1], 50)
    for ax, share in zip(axes, [1.0, 0.25]):
        for (name, (sb, pb)), col in zip(MIGRATION_SCHEMES.items(), colors):
            vb = migration_tx_vbytes(sb, pb)
            ax.plot(grid / 1e6, [migration_days(n, vb, block_share=share) for n in grid], color=col, label=name)
            ax.plot([n / 1e6 for n in UTXO_SCENARIOS],
                    [migration_days(n, vb, block_share=share) for n in UTXO_SCENARIOS], "o", color=col, ms=4)
        ax.set_yscale("log")
        ax.set_xlabel("UTXOs to migrate (millions, scenario)")
        ax.set_title(f"{int(share * 100)}% of block space (model)")
        style(ax)
    axes[0].set_ylabel("days (log scale)")
    axes[0].legend(frameon=False, fontsize=8)
    fig.suptitle("Modelled days to migrate UTXOs: 1-in-1-out, 1,000,000 vB blocks, 144 a day", fontsize=10)
    fig.tight_layout()
    fig.savefig(OUT / "migration_days.png", dpi=150)
    plt.close(fig)
    return out


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "predictions.json").write_text(json.dumps(PREDICTIONS, indent=2) + "\n")
    rng = random.Random(SEED)
    nrng = np.random.default_rng(SEED)
    t0 = time.time()
    results = {"seed": SEED}
    results["sizes"] = exp_sizes(rng)
    results["winternitz"] = exp_winternitz(rng)
    results["lwe"] = exp_lwe(nrng)
    results["lamport_reuse"] = exp_lamport(rng)
    results["wots_reuse"] = exp_wots_reuse(rng, nrng)
    results["migration"] = exp_migration()
    results["runtime_seconds"] = round(time.time() - t0, 1)
    (OUT / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    print(f"\nDone in {results['runtime_seconds']} s. Outputs in {OUT}")


if __name__ == "__main__":
    main()
