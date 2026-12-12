"""E4.1 detector core and stage 1 helpers (synthetic data only)."""
import os
import sys
from types import SimpleNamespace as NS

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import bench_e41_stage1 as st1  # noqa: E402
import e41_core as core  # noqa: E402


def _f(t, src, dst, dport=443, proto=6, bfwd=100, pbwd=3, sni=""):
    return NS(start_ts=t, src_ip=src, dst_ip=dst, dst_port=dport, proto=proto, bytes_fwd=bfwd, packets_bwd=pbwd,
              client_tls=NS(sni=sni) if sni else None, packets=[NS(payload=b"SECRET")])


def test_flow_records_only_host_initiated_and_metadata_only():
    flows = [_f(5, "10.0.0.5", "1.1.1.1", sni="a.example"), _f(1, "10.0.0.5", "8.8.8.8", dport=53, proto=17),
             _f(2, "1.1.1.1", "10.0.0.5"), _f(3, "10.0.0.5", "2.2.2.2", pbwd=0)]
    r = core.flow_records(flows, "10.0.0.5")
    assert r["start"].tolist() == [1, 3, 5]
    assert r["dns"].tolist() == [True, False, False] and r["failed"].tolist() == [False, True, False]
    assert r["sni"].tolist() == ["", "", "a.example"]
    assert set(r) == {"start", "dst", "dport", "sni", "bytes_out", "dns", "failed"}       # no payload field
    assert all(b"SECRET" not in np.asarray(v).tobytes() for v in r.values())


def test_window_counts_new_destinations_and_sni():
    rec = core.flow_records([_f(0, "h", "a", sni="x"), _f(10, "h", "a", sni="x"), _f(70, "h", "b", sni="y"),
                             _f(80, "h", "a", dport=80), _f(130, "h", "c", dport=53, proto=17)], "h")
    c, starts = core.window_counts(rec, 60.0, 0.0, 130.0)
    i = {n: k for k, n in enumerate(core.FEATURES)}
    assert starts.tolist() == [0, 60, 120]
    assert c[:, i["flows"]].tolist() == [2, 2, 1]
    assert c[:, i["new_dst_ips"]].tolist() == [1, 1, 1]       # a, then b, then c
    assert c[:, i["new_sni"]].tolist() == [1, 1, 0]
    assert c[:, i["dst_ports"]].tolist() == [1, 2, 1] and c[:, i["dns_flows"]].tolist() == [0, 0, 1]


def test_scores_warm_up_and_spike():
    w = 600.0
    n = 60                                     # 10 h of windows
    counts = np.ones((n, len(core.FEATURES)))
    counts[50, 0] = 1000                       # spike in flows
    starts = w * np.arange(n)
    s = core.window_scores(counts, starts, w, 0.0, "max")
    assert np.isnan(s[:35]).all() and np.isfinite(s[35:]).all()      # windows ending before 6 h are warm-up
    assert s[50] == s[35:].max() and s[50] > 3 and s[49] == 0
    assert core.window_scores(counts, starts, w, 0.0, "sum")[50] >= s[50]


def test_threshold_per_host_day_ties_never_split():
    neg = np.array([5.0, 4.0, 4.0, 1.0, 0.0])
    assert core.threshold_per_host_day(neg, 48.0) > 4.0               # 2 allowed, but 4.0 is tied -> only 1 alert
    assert (neg >= core.threshold_per_host_day(neg, 72.0)).sum() == 3
    assert core.threshold_per_host_day(neg, 10.0) > 5.0               # 0 allowed
    assert core.threshold_per_host_day(np.array([np.nan]), 48.0) == float("inf")


def test_window_labels():
    starts = np.array([0., 60., 120., 180., 240.])
    assert st1.window_labels(starts, 60.0, 130.0, None).tolist() == [0, 0, -1, 1, 1]
    assert st1.window_labels(starts, 60.0, 120.0, 240.0).tolist() == [0, 0, 1, 1, -1]
    assert st1.window_labels(starts, 60.0, None, None).tolist() == [0] * 5
