import json
import math
from pathlib import Path

import pytest

from cipherlab.modmath import costs

RESULTS = Path(__file__).resolve().parents[1] / "labs" / "02-number-theory" / "out" / "results.json"


def test_closed_forms():
    assert costs.modexp_mults(2048) == 1.5 * 2047
    assert math.isclose(costs.prime_search_candidates(1024), 354.9, abs_tol=0.05)


def test_fits_match_results_json():
    r = json.loads(RESULTS.read_text())
    for kind, fits in (("factoring", costs._FACTOR_FITS), ("dlog", costs._DLOG_FITS)):
        for method, fit in fits.items():
            got = r[kind][method]
            assert fit["slope"] == got["slope"] and fit["intercept"] == got["intercept"]
            assert fit["range"] == (min(got["bits"]), max(got["bits"]))


def test_fitted_models_reproduce_measured_means():
    r = json.loads(RESULTS.read_text())
    for method in ("trial", "rho"):
        for bits, mean in r["factoring"][method]["mean_work"].items():
            assert 0.5 < costs.factor_work(int(bits), method) / mean < 2.0
    for method in ("brute", "bsgs"):
        for bits, mean in r["dlog"][method]["mean_work"].items():
            assert 0.5 < costs.dlog_work(int(bits), method) / mean < 2.0


def test_slopes_and_errors():
    assert math.isclose(math.log2(costs.factor_work(60, "rho") / costs.factor_work(40, "rho")), 20 * 0.2522)
    assert costs.valid_range("dlog", "bsgs") == (16, 40)
    with pytest.raises(ValueError):
        costs.factor_work(40, "nfs")
    with pytest.raises(ValueError):
        costs.dlog_work(40, "rho")
