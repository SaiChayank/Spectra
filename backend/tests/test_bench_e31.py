"""Pure helpers of scripts/bench_e31.py and scripts/e31_prep.py (synthetic data only)."""
import os
import struct
import sys

import numpy as np
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import bench_e31 as b  # noqa: E402
import e31_prep as prep  # noqa: E402


def test_split_labels_drops_spanning_flows_and_separates_control():
    start = np.array([0., 5., 9., 10., 15., 20., 25.])
    end = np.array([1., 8., 11., 12., 16., 21., 26.])
    m = b.split_labels(start, end, inst=10.0, dis=20.0)
    assert m["neg"].tolist() == [True, True, False, False, False, False, False]      # 9..11 spans the instant: dropped
    assert m["pos"].tolist() == [False, False, False, True, True, False, False]
    assert m["control"].tolist() == [False, False, False, False, False, True, True]
    m2 = b.split_labels(start, end, inst=10.0, dis=None)
    assert m2["pos"].sum() == 4 and not m2["control"].any()


def test_rates_and_gate():
    s = np.array([0.9, 0.1, 0.9, 0.9, 0.2])
    pre = b.rates(s, 0.5, np.array([1, 1, 0, 0, 0], bool), 0, 3600)
    post = b.rates(s, 0.5, np.array([0, 0, 1, 1, 1], bool), 3600, 7200)
    assert pre["alerts_per_hour"] == 1 and post["alerts_per_hour"] == 2 and post["share"] == pytest.approx(2 / 3)
    ok = {"roc_auc_ci95": [0.51, 0.7]}
    assert b.gate_capture(ok, pre, post)                                     # exactly 2x passes
    assert not b.gate_capture({"roc_auc_ci95": [0.5, 0.7]}, pre, post)        # CI must be strictly above 0.5
    zero = {"alerts_per_hour": 0.0}
    assert not b.gate_capture(ok, zero, zero)                                 # 0 after infection never passes
    assert b.gate_capture(ok, zero, {"alerts_per_hour": 0.1})


def test_auc_ci_handles_empty_class():
    assert b.auc_ci(np.array([]), np.array([0.1]))["roc_auc"] is None
    r = b.auc_ci(np.array([0.9, 0.8]), np.array([0.1, 0.2]), b=50)
    assert r["roc_auc"] == 1.0 and r["roc_auc_ci95"][0] == 1.0


def test_prep_packet_timestamp_reads_headers_only(tmp_path):
    blob = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i in range(5):
        blob += struct.pack("<IIII", 100 + i, 250000, 3, 3) + b"abc"
    p = tmp_path / "x.pcap"
    p.write_bytes(blob)
    assert prep.pcap_packet_ts(str(p), 1) == 100.25 and prep.pcap_packet_ts(str(p), 5) == 104.25
    with pytest.raises(ValueError):
        prep.pcap_packet_ts(str(p), 6)


def test_prep_internal_and_readme_host(tmp_path):
    assert prep.internal("10.0.2.15") and not prep.internal("10.0.2.2") and not prep.internal("8.8.8.8")
    r = tmp_path / "README-2.md"
    r.write_text("# IP Addresses\n    - Infected host: 10.0.2.15\n")
    assert prep.readme_host(str(r)) == "10.0.2.15" and prep.readme_host(str(tmp_path / "none.md")) is None
