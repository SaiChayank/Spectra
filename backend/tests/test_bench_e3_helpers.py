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


# ---- amendment E3-A3: a capture ending in a partial record header (synthetic pcaps only)
def _udp(src: str, dst: str, sport: int, dport: int) -> bytes:
    import socket
    import struct
    ip = bytearray(20)
    ip[0] = 0x45
    struct.pack_into(">H", ip, 2, 28)
    ip[8], ip[9] = 64, 17
    ip[12:16], ip[16:20] = socket.inet_aton(src), socket.inet_aton(dst)
    return b"\x00" * 12 + b"\x08\x00" + bytes(ip) + struct.pack(">HHHH", sport, dport, 8, 0)


def _pcap_bytes() -> bytes:
    import struct
    blob = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i in range(40):
        raw = _udp("10.0.0.1", f"10.0.0.{2 + i % 4}", 40000 + i % 4, 53)
        blob += struct.pack("<IIII", 1_600_000_000 + i, 0, len(raw), len(raw)) + raw
    return blob


def _keys(flows):
    return sorted((f.src_ip, f.src_port, f.dst_ip, f.dst_port, f.start_ts) for f in flows)


@pytest.mark.parametrize("tail", [1, 2, 14, 15])
def test_partial_final_header_reads_every_complete_record(tmp_path, tail):
    good, cut = tmp_path / "good.pcap", tmp_path / "cut.pcap"
    good.write_bytes(_pcap_bytes())
    cut.write_bytes(_pcap_bytes() + b"\x01" * tail)
    with pytest.raises(e3.CaptureError):
        e3.collect_flows(str(cut))                 # production reader stays strict
    assert e3.partial_tail_bytes(str(cut)) == tail and e3.partial_tail_bytes(str(good)) is None
    flows = e3.collect_flows_e3(str(cut))
    assert flows and _keys(flows) == _keys(e3.collect_flows(str(good)))
    assert e3.TAIL_TOLERATED[str(cut)] == tail


def test_cut_record_body_is_not_tolerated(tmp_path):
    p = tmp_path / "body.pcap"
    p.write_bytes(_pcap_bytes()[:-5])              # last record's packet bytes cut
    assert e3.partial_tail_bytes(str(p)) is None
    with pytest.raises(e3.CaptureError):
        e3.collect_flows_e3(str(p))
