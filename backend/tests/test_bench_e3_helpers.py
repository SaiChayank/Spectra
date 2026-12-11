"""Pure helpers of scripts/bench_e3.py (synthetic data only; no held-out capture is touched)."""
import hashlib
import os
import sys

import numpy as np
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import bench_e3 as e3  # noqa: E402

from spectra.eval.metrics import recall_at_fpr, roc_auc  # noqa: E402


@pytest.mark.parametrize("seed", range(6))
def test_fast_metrics_match_library(seed):
    r = np.random.default_rng(seed)
    pos = np.round(r.normal(1, 1, 300), 1)       # rounding forces ties
    neg = np.round(r.normal(0, 1, 500), 1)
    for fpr in (0.01, 0.05, 0.2):
        lib = recall_at_fpr(list(pos), list(neg), fpr)
        rec, reached = e3.recall_fast(pos, neg, fpr)
        assert rec == pytest.approx(lib["recall"]) and reached == pytest.approx(lib["fpr"])
    assert e3.auc_fast(pos, neg) == pytest.approx(roc_auc(list(pos), list(neg)))


def test_threshold_at_fpr_never_splits_ties():
    neg = np.array([0.0] * 90 + [0.5] * 10)
    t = e3.threshold_at_fpr(neg, 0.05)               # 10 % tie block cannot be split -> excluded
    assert (neg >= t).mean() == 0.0
    assert (neg >= e3.threshold_at_fpr(neg, 0.10)).mean() == 0.10


def test_cap_and_time_split():
    assert len(e3.cap_idx(10)) == 10 and len(e3.cap_idx(50_000)) == e3.CAP
    assert (e3.cap_idx(50_000) == e3.cap_idx(50_000)).all()
    tr, ca = e3.time_split(np.array([5.0, 1, 4, 2, 3, 9, 8, 7, 6, 0]))
    assert set(ca.tolist()) == {5, 6}                 # start times 9 and 8 are the latest 20 %


def test_paired_bootstrap_uses_same_indices():
    r = np.random.default_rng(0)
    p, q = r.normal(2, 1, 200), r.normal(0, 1, 400)
    b = e3.paired_bootstrap({"hgb": (p, q), "iso": (p.copy(), q.copy()), "rf": (p, q)}, b=20)
    assert np.array_equal(b["recall"]["hgb"], b["recall"]["iso"])


def test_verify_held_out(tmp_path):
    (tmp_path / "A").mkdir()
    f = tmp_path / "A" / "x.pcap"
    f.write_bytes(b"abc")
    good = {"A/x.pcap": hashlib.sha256(b"abc").hexdigest()}
    assert e3.verify_held_out(str(tmp_path), good, ["A"])[1] == []
    assert e3.verify_held_out(str(tmp_path), None, ["A"])[1]
    assert e3.verify_held_out(str(tmp_path), {"A/x.pcap": "0" * 64}, ["A"])[1]
    (tmp_path / "A" / "y.pcap").write_bytes(b"z")
    assert any("not in the amendment" in p for p in e3.verify_held_out(str(tmp_path), good, ["A"])[1])


def test_amendment_lookup_and_host_filter():
    assert e3.amendment_hashes({"amendments": [{"x": 1}, {"capture_sha256": {"a/b.pcap": "h"}}]}) == {"a/b.pcap": "h"}
    assert e3.amendment_hashes({"amendments": []}) is None
    m = e3.host_flows_mask(np.array(["h", "a", "b"]), np.array(["a", "h", "c"]), "h")
    assert m.tolist() == [True, True, False]


def test_label_shares(tmp_path):
    p = tmp_path / "f.csv"
    p.write_text("SrcAddr,DstAddr,Label\nh,x,From-Botnet-V1\nx,h,From-Normal-V1\nh,y,Background\nq,r,Botnet\n")
    s = e3.label_shares(str(p), "h")
    assert (s["rows"], s["botnet"], s["normal"], s["other"]) == (3, 1, 1, 1)
