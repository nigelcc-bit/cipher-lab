import json
import math
from pathlib import Path

import pytest

from cipherlab.btc.timing import issued_supply, mean_block_time, on_spend_success

RESULTS = Path(__file__).resolve().parents[1] / "labs" / "05-bitcoin" / "out" / "results.json"


def test_race_table():
    assert round(on_spend_success(9, 10), 4) == 0.4066
    assert round(on_spend_success(9, 2.5), 4) == 0.0273
    assert round(on_spend_success(9, 1.25), 6) == 0.000747
    assert round(on_spend_success(9, 1.0), 6) == 0.000123


def test_congestion_erlang():
    assert math.isclose(on_spend_success(9, 10, 2), math.exp(-0.9) * 1.9)
    assert round(on_spend_success(9, 10, 2), 3) == 0.772
    vals = [on_spend_success(9, 10, k) for k in range(1, 7)]
    assert vals == sorted(vals) and vals[-1] < 1
    with pytest.raises(ValueError):
        on_spend_success(9, 10, 0)


def test_mean_block_time():
    assert math.isclose(mean_block_time(0.0), 1_209_600 / 2014)
    assert math.isclose(mean_block_time(0.10), 1_209_600 / 2014 / 1.10)
    assert mean_block_time(0.0) > 600  # the off-by-one makes blocks slower, not faster


def test_model_matches_simulation():
    r = json.loads(RESULTS.read_text())
    for rate, row in r["difficulty"].items():
        if rate == "clamp":
            continue
        lo, hi = row["ci"]
        assert lo <= mean_block_time(float(rate)) <= hi
    for k, row in r["congestion"].items():
        lo, hi = row["ci"]
        assert lo <= on_spend_success(9, 10, int(k)) <= hi


def test_issued_supply_reexport():
    assert issued_supply(0) == 50 * 100_000_000
