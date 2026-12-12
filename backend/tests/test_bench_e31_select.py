"""Pure helpers of scripts/bench_e31_select.py (synthetic data only)."""
import os
import sys

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import bench_e31_select as s  # noqa: E402


def _res(r, auc):
    return {"oof_recall_at_fpr_1pct": r, "oof_roc_auc": auc}


def test_select_highest_recall_then_auc_then_order():
    assert s.select({"RF": _res(0.5, 0.9), "HGB_raw": _res(0.6, 0.8), "HGB_iso": _res(0.1, 0.99)}) == "HGB_raw"
    assert s.select({"RF": _res(0.5, 0.9), "HGB_raw": _res(0.5, 0.95), "HGB_iso": _res(0.5, 0.95)}) == "HGB_raw"
    assert s.select({"RF": _res(0.5, 0.9), "HGB_raw": _res(0.5, 0.9), "HGB_iso": _res(0.5, 0.9)}) == "RF"


def test_grouped_training_keeps_groups_and_time_split():
    r = np.random.default_rng(0)
    caps = [{"name": f"c{i}", "X": r.normal(size=(100, 3)), "y": (np.arange(100) % (2 + i) == 0).astype(int),
             "start": r.uniform(0, 1000, 100)} for i in range(3)]
    d = s.build_training_grouped(caps)
    assert len(d["ytr"]) + len(d["ycal"]) == 300
    assert set(np.unique(d["gtr"])) == {0, 1, 2} and len(d["gtr"]) == len(d["ytr"]) and len(d["gcal"]) == len(d["ycal"])
    for g in range(3):  # calibration rows are the latest 20 % of each capture
        assert (d["gcal"] == g).sum() == 20


def test_fit_score_candidates_shapes_and_bounds():
    r = np.random.default_rng(1)
    X = r.normal(size=(400, 4)); y = (X[:, 0] + r.normal(0, .5, 400) > 0).astype(int)  # noqa: E702
    for kind in s.CANDIDATES:
        te, ca = s.fit_score(kind, X[:300], y[:300], X[300:350], y[300:350], X[350:])
        assert te.shape == (50,) and ca.shape == (50,) and (te >= 0).all() and (te <= 1).all()
