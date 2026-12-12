#!/usr/bin/env python
"""E3: supervised flow model judged on held-out malware families (ci/prereg/e3.json, frozen 2026-12-12).

    cd backend
    python scripts/bench_e3.py --out <json> [--suricata-out <dir>] [--prereg ../ci/prereg/e3.json]
    python scripts/bench_e3.py --out <json> --train-only      # trains and prints the calibration threshold; never touches held-out data

Written before any held-out capture was read; nothing here is fitted to held-out data.
* Refuses to run (unless --train-only) when the prereg has no amendment with a "capture_sha256" map covering every held-out
  pcap ("<folder>/<file>" -> sha256) or when any held-out file's SHA-256 differs from it.
* Training ("all data already seen"): CTU benign (bench_ctu.TRAIN + TEST_BENIGN) vs CTU botnets (pcap-level labels), HIKARI
  TRAIN + TEST (per-flow labels via 4-tuple, unlabelled dropped), CIC-2018 Bot day (labels exactly as bench_cic2018.main).  At most
  20,000 flows per class per capture (numpy default_rng(1337)); the last 20 % of every capture's capped flows by flow start time
  are the calibration slice, the models train on the first 80 %.
* Models: HistGradientBoosting (random_state=1337, class_weight balanced) + isotonic calibration on the calibration slice;
  RandomForest(300); isolation forest (SpectraDetector) fitted on CTU-Normal bench_ctu.TRAIN as in section 16.
  Operating threshold = calibrated probability where the calibration slice's benign flows reach 1 % false positives.
* Held-out: per capture only flows with the named host as an endpoint, cap 20,000 (seed 1337); positives per family = union of its
  captures, negatives = union of the six benign captures.  Gate: a family passes iff the paired-bootstrap (B=1000, seed 1337,
  same indices for both models) 95 % CI of recall@1%FPR(HGB) - recall@1%FPR(IF) is above 0 AND HGB recall@1%FPR >= 0.5;
  PASS iff >= 2 families pass.
* Metrics are computed with numpy equivalents of spectra.eval.metrics (ties never split); tests/test_bench_e3_helpers.py checks
  they equal the library functions.  Point estimates in the output also come from the numpy code.
* Metadata only: flows are 39 numeric features plus endpoints; no payload bytes exist in this path.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import platform
import re
import sys
from collections import Counter

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import bench_cic2018 as cic  # noqa: E402
import bench_ctu as ctu  # noqa: E402
import bench_hikari as hik  # noqa: E402
import bench_lofo as lofo  # noqa: E402
from scipy.stats import rankdata  # noqa: E402
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier  # noqa: E402
from sklearn.isotonic import IsotonicRegression  # noqa: E402
from sklearn.model_selection import StratifiedKFold, cross_val_score  # noqa: E402

from spectra.features.extractor import FEATURE_NAMES, flows_to_matrix  # noqa: E402
from spectra.ml.model import SpectraDetector  # noqa: E402
from spectra.capture import open_source  # noqa: E402
from spectra.capture.base import CaptureError  # noqa: E402
from spectra.parse.flow import FlowTracker  # noqa: E402
from spectra.tools import collect_flows  # noqa: E402

SEED, BOOT, CAP, CAL_FRAC, FPR = 1337, 1000, 20_000, 0.2, 0.01
BACKEND = os.path.dirname(HERE)
HOME = os.path.expanduser("~/Projects/Spectra_bench_data")
HOSTS = {
    "CTU-Malware-Capture-Botnet-261-1": "192.168.1.125",
    "CTU-Malware-Capture-Botnet-327-1": "192.168.1.121",
    "CTU-Malware-Capture-Botnet-218-1": "192.168.1.129",
    "CTU-Malware-Capture-Botnet-322-1": "192.168.1.116",
    "CTU-Malware-Capture-Botnet-326-1": "192.168.1.120",
    "CTU-Malware-Capture-Botnet-346-1": "192.168.1.122",
    "CTU-Malware-Capture-Botnet-264-1": "192.168.1.113",
    "CTU-Malware-Capture-Botnet-345-1": "192.168.1.121",
    "CTU-Malware-Capture-Botnet-348-1": "192.168.1.130",
    "CTU-Normal-22": "192.168.1.191",
    "CTU-Normal-25": "10.0.2.15",
    "CTU-Normal-29": "10.0.2.15",
    "CTU-Normal-30": "10.0.2.15",
    "CTU-Normal-31": "10.0.2.15",
    "CTU-Normal-32": "10.0.2.15",
}
COBALT = ("CTU-Malware-Capture-Botnet-345-1", "2018-04-03_win11-copy.binetflow.labeled")
PCAP_EXT = (".pcap", ".pcapng")
KINDS = ("hgb", "rf", "iso")


# ---------------------------------------------------------------- pure helpers (unit-tested)
def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for c in iter(lambda: fh.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def folder_name(entry: str) -> str:
    """'CTU-Malware-Capture-Botnet-261-1 (2017-03-14..., 204M)' -> 'CTU-Malware-Capture-Botnet-261-1'."""
    return entry.split()[0]


def held_out_layout(prereg: dict) -> tuple[dict, list]:
    sel = prereg["data"]["held_out_selected"]
    fams = {f: [folder_name(e) for e in v] for f, v in sel["malicious_families"].items()}
    return fams, [folder_name(e) for e in sel["benign_era_matched"]]


def amendment_hashes(prereg: dict) -> dict | None:
    for am in prereg.get("amendments", []):
        if isinstance(am, dict) and "capture_sha256" in am:
            return dict(am["capture_sha256"])
    return None


def verify_held_out(root: str, hashes: dict | None, folders: list[str]) -> tuple[dict, list[str]]:
    """Return ({relpath: sha256 actually computed}, problems).  Any problem means: refuse to run."""
    problems: list[str] = []
    if not hashes:
        return {}, ["prereg has no amendment with a 'capture_sha256' map (data-only amendment recording the held-out hashes)"]
    actual: dict[str, str] = {}
    for rel, want in sorted(hashes.items()):
        p = os.path.join(root, rel)
        if not os.path.isfile(p):
            problems.append(f"{rel}: listed in the amendment but missing on disk")
            continue
        actual[rel] = sha256(p)
        if actual[rel] != want:
            problems.append(f"{rel}: SHA-256 mismatch (amendment {want}, file {actual[rel]})")
    for folder in folders:
        d = os.path.join(root, folder)
        if not os.path.isdir(d):
            problems.append(f"{folder}: folder missing")
            continue
        pcaps = sorted(f for f in os.listdir(d) if f.lower().endswith(PCAP_EXT))
        if not pcaps:
            problems.append(f"{folder}: no pcap on disk")
        for f in pcaps:
            if f"{folder}/{f}" not in hashes:
                problems.append(f"{folder}/{f}: pcap on disk but not in the amendment's capture_sha256")
        if not any(k.startswith(folder + "/") and k.lower().endswith(PCAP_EXT) for k in hashes):
            problems.append(f"{folder}: amendment lists no pcap for this folder")
    return actual, problems


def capture_files(hashes: dict, folder: str) -> list[str]:
    return sorted(k for k in hashes if k.startswith(folder + "/") and k.lower().endswith(PCAP_EXT))


def cap_idx(n: int, cap: int = CAP) -> np.ndarray:
    """Indices kept by the flow cap: all, or `cap` sampled without replacement with a fresh default_rng(1337)."""
    if n <= cap:
        return np.arange(n)
    return np.sort(np.random.default_rng(SEED).choice(n, cap, replace=False))


def time_split(start: np.ndarray, frac: float = CAL_FRAC) -> tuple[np.ndarray, np.ndarray]:
    """(train_idx, cal_idx): the last `frac` of the flows by start time are calibration (stable order for ties)."""
    order = np.argsort(start, kind="stable")
    n_cal = min(max(1, int(round(frac * len(order)))), len(order) - 1) if len(order) > 1 else 0
    return order[: len(order) - n_cal], order[len(order) - n_cal:]


def threshold_at_fpr(neg: np.ndarray, fpr: float = FPR) -> float:
    """Smallest t with mean(neg >= t) <= fpr (rule: flag if score >= t; ties never split)."""
    neg = np.asarray(neg, float)
    k = int(np.floor(fpr * len(neg) + 1e-9))
    s = np.sort(neg)
    n = len(s)
    if k >= n:
        return float(s[0])
    x = s[n - k - 1]                       # largest neg value that cannot be flagged
    return float(np.nextafter(x, np.inf))


def recall_fast(pos: np.ndarray, neg: np.ndarray, fpr: float = FPR) -> tuple[float, float]:
    """(recall, fpr reached) with the semantics of spectra.eval.metrics.recall_at_fpr."""
    n = len(neg)
    k = int(np.floor(fpr * n + 1e-9))
    if k >= n:
        return float((pos >= neg.min()).mean()), float((neg >= neg.min()).mean())
    x = np.partition(neg, n - k - 1)[n - k - 1]
    return float((pos > x).mean()), float((neg > x).mean())


def auc_fast(pos: np.ndarray, neg: np.ndarray) -> float:
    r = rankdata(np.concatenate([pos, neg]))
    n_p, n_n = len(pos), len(neg)
    return float((r[:n_p].sum() - n_p * (n_p + 1) / 2.0) / (n_p * n_n))


def pct_ci(v: np.ndarray) -> list[float]:
    """Same interval convention as spectra.eval.metrics.bootstrap_ci (sorted values, 2.5 % / 97.5 % positions)."""
    s = np.sort(v)
    return [float(s[int(0.025 * (len(s) - 1))]), float(s[int(round(0.975 * (len(s) - 1)))])]


def paired_bootstrap(scores: dict, b: int = BOOT, seed: int = SEED) -> dict:
    """scores = {model: (pos, neg)}.  Each replicate resamples positives and negatives separately with replacement, with the
    SAME indices for every model.  Returns per-model recall@1%FPR and AUC replicate arrays."""
    rng = np.random.default_rng(seed)
    first = next(iter(scores.values()))
    n_p, n_n = len(first[0]), len(first[1])
    rec = {m: np.empty(b) for m in scores}
    auc = {m: np.empty(b) for m in scores}
    for i in range(b):
        ip, ineg = rng.integers(0, n_p, n_p), rng.integers(0, n_n, n_n)
        for m, (p, q) in scores.items():
            rec[m][i] = recall_fast(p[ip], q[ineg])[0]
            auc[m][i] = auc_fast(p[ip], q[ineg])
    return {"recall": rec, "auc": auc}


def family_result(scores: dict, thr: float, boot: dict | None) -> dict:
    out: dict = {"n_pos": int(len(scores["hgb"][0])), "n_neg": int(len(scores["hgb"][1]))}
    for m, (p, q) in scores.items():
        r, f = recall_fast(p, q)
        d = {"recall_at_fpr_1pct": r, "fpr_reached": f, "roc_auc": auc_fast(p, q)}
        if boot is not None:
            d["recall_at_fpr_1pct_ci95"] = pct_ci(boot["recall"][m])
            d["roc_auc_ci95"] = pct_ci(boot["auc"][m])
        out[m] = d
    p, q = scores["hgb"]
    out["hgb_at_fixed_threshold"] = {"threshold": thr, "recall": float((p >= thr).mean()), "fpr": float((q >= thr).mean())}
    if boot is not None:
        diff = boot["recall"]["hgb"] - boot["recall"]["iso"]
        lo, hi = float(np.percentile(diff, 2.5)), float(np.percentile(diff, 97.5))
        point = out["hgb"]["recall_at_fpr_1pct"] - out["iso"]["recall_at_fpr_1pct"]
        out["paired_diff_hgb_minus_iso"] = {"point": point, "ci95": [lo, hi], "bootstrap": BOOT, "seed": SEED}
        out["passes"] = bool(lo > 0 and out["hgb"]["recall_at_fpr_1pct"] >= 0.5)
    return out


def host_flows_mask(src: np.ndarray, dst: np.ndarray, host: str) -> np.ndarray:
    return (src == host) | (dst == host)


def label_shares(path: str, host: str) -> dict:
    """Share of the host's binetflow rows whose Label contains Botnet / Normal / other (the Label column only)."""
    c: Counter = Counter()
    with open(path, encoding="utf-8", errors="replace", newline="") as fh:
        for r in csv.DictReader(fh):
            if host not in (r.get("SrcAddr"), r.get("DstAddr")):
                continue
            lab = r.get("Label", "")
            c["botnet" if "Botnet" in lab else "normal" if "Normal" in lab else "other"] += 1
    n = sum(c.values())
    return {"host": host, "rows": n, **{k: c.get(k, 0) for k in ("botnet", "normal", "other")},
            **{f"share_{k}": (c.get(k, 0) / n if n else None) for k in ("botnet", "normal", "other")}}


def git(*a: str) -> str:
    return ctu.git(*a)


# ---------------------------------------------------------------- E3-A3: captures ending in a partial record header
TAIL_TOLERATED: dict[str, int] = {}   # path -> trailing bytes ignored (reported)


def partial_tail_bytes(path: str) -> int | None:
    """Walk classic-pcap record headers only (lengths, never packet bytes). Return the number of bytes after the
    last complete record if that remainder is a partial 16-byte record header (1..15 bytes), else None."""
    import struct
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        magic = fh.read(4)
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            end = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            end = ">"
        else:
            return None
        off = 24
        while True:
            fh.seek(off)
            h = fh.read(16)
            if len(h) < 16:
                rem = size - off
                return rem if 0 < rem < 16 else None
            incl = struct.unpack(end + "IIII", h)[2]
            if off + 16 + incl > size:
                return None          # a record body is cut: not tolerated
            off += 16 + incl


def collect_flows_e3(path: str, idle_timeout: float = 30.0, bucket: int = 5) -> list:
    """collect_flows, except that a capture whose ONLY defect is a partial final record header (checked by
    partial_tail_bytes) is read up to its last complete record (amendment E3-A3). Any other read error is raised."""
    try:
        return collect_flows(path, max_flows=2_000_000)
    except CaptureError as exc:
        if "ends inside a record header" not in str(exc):
            raise
        tail = partial_tail_bytes(path)
        if tail is None:
            raise
    flows: list = []
    tracker = FlowTracker(idle_timeout=idle_timeout, on_complete=flows.append)
    last = None
    try:
        for pkt in open_source("pcap", path=path).packets():
            ts = float(pkt.time)
            tracker.process(pkt, ts)
            if last is None:
                last = ts
            elif ts - last >= bucket:
                for _ in tracker.flush_expired(ts):
                    pass
                last = ts
    except CaptureError as exc:
        if "ends inside a record header" not in str(exc):
            raise
    list(tracker.flush_all())
    if len(flows) > 2_000_000:
        raise RuntimeError(f"{path}: more than 2,000,000 flows")
    TAIL_TOLERATED[path] = tail
    print(f"  E3-A3: {os.path.basename(path)} read to its last complete record ({tail} trailing bytes ignored)")
    return flows


# ---------------------------------------------------------------- flow loading (cached by SHA-256, new key ".e3.npz")
def flows_cached(path: str, digest: str, cache: str, host: str | None = None) -> dict:
    """X, start time, 4-tuple strings for one capture (optionally only flows with `host` as an endpoint)."""
    key = os.path.join(cache, f"{digest}.{host or 'all'}.e3.npz")
    if os.path.isfile(key):
        d = np.load(key, allow_pickle=False)
        return {"X": d["X"], "start": d["start"], "tup": d["tup"], "n_total": int(d["n_total"])}
    flows = collect_flows_e3(path)
    n_total = len(flows)
    if host is not None:
        flows = [f for f in flows if host in (f.src_ip, f.dst_ip)]
    X = flows_to_matrix(flows) if flows else np.empty((0, len(FEATURE_NAMES)))
    start = np.array([float(f.start_ts) for f in flows], dtype=float)
    tup = np.array([f"{f.src_ip}|{int(f.src_port)}|{f.dst_ip}|{int(f.dst_port)}" for f in flows], dtype="U120")
    np.savez(key, X=X, start=start, tup=tup, n_total=n_total)
    return {"X": X, "start": start, "tup": tup, "n_total": n_total}


def split_tuple(s: str) -> tuple:
    a, b, c, d = s.split("|")
    return a, int(b), c, int(d)


# ---------------------------------------------------------------- training data
def ctu_captures(datasets: str, inputs: dict) -> list[dict]:
    import json as _json
    man = {e["filename"]: e for e in _json.load(open(os.path.join(datasets, "manifest.json")))["entries"]}
    cache = os.path.join(datasets, ".feature-cache")
    os.makedirs(cache, exist_ok=True)
    out = []
    for name, y in [(n, 0) for n in ctu.TRAIN + ctu.TEST_BENIGN] + [(n, 1) for n in ctu.BOTNET]:
        p = os.path.join(datasets, name)
        digest = sha256(p)
        if digest != man[name]["sha256"]:
            raise SystemExit(f"SHA-256 mismatch for {name}: manifest {man[name]['sha256']}, file {digest}")
        inputs[f"ctu/{name}"] = digest
        d = flows_cached(p, digest, cache)
        out.append({"name": f"ctu/{name}", "X": d["X"], "start": d["start"], "y": np.full(len(d["X"]), y)})
        print(f"  ctu {name}: {len(d['X'])} flows", file=sys.stderr, flush=True)
    return out


def hikari_captures(root: str, inputs: dict) -> list[dict]:
    cache = os.path.join(root, ".feature-cache")
    os.makedirs(cache, exist_ok=True)
    label_files = [os.path.join(root, "ALLFLOWMETER_HIKARI2021.csv"), os.path.join(root, "labels2022.csv")]
    labels, _ = hik.load_labels(label_files)
    for f in label_files:
        inputs[f"hikari/{os.path.basename(f)}"] = sha256(f)
    out = []
    for name in hik.TRAIN + hik.TEST:
        p = os.path.join(root, name)
        digest = sha256(p)
        inputs[f"hikari/{name}"] = digest
        d = flows_cached(p, digest, cache)
        lab = [hik.label_of(split_tuple(t), labels) for t in d["tup"]]
        keep = np.array([x is not None for x in lab], dtype=bool)
        y = np.array([x[0] if x is not None else 0 for x in lab])
        out.append({"name": f"hikari/{name}", "X": d["X"][keep], "start": d["start"][keep], "y": y[keep],
                    "dropped_unlabelled": int((~keep).sum())})
        print(f"  hikari {name}: {int(keep.sum())} labelled of {len(keep)}", file=sys.stderr, flush=True)
    return out


def cic_captures(root: str, inputs: dict) -> tuple[list[dict], dict]:
    """Labels exactly as bench_cic2018.main: positives = victim flows with the C2 inside a window, negatives = non-victim hosts'
    flows without the C2; other victim flows and C2 flows outside the windows stay excluded."""
    import glob
    cache = os.path.join(root, ".feature-cache")
    os.makedirs(cache, exist_ok=True)
    fri = sorted(p for p in glob.glob(os.path.join(root, "Friday-02-03-2018__*")) if not p.endswith(".log"))
    victims = [p for p in fri if cic.host_octet(os.path.basename(p)) in cic.VICTIMS and "EC2AMAZ-O4EL3NG" in p]
    others = [p for p in fri if p not in victims]
    data = {p: cic.tolerant_flows(p, cache) for p in victims + others}
    for p, d in data.items():
        inputs[f"cic2018/{os.path.basename(p)}"] = d["sha256"]
    c2_ts = [m[4] for p in victims for m in data[p]["meta"] if cic.C2 in (m[0], m[2])]
    if not c2_ts:
        raise SystemExit("CIC-2018: no flow with the C2 address in the victim captures")
    offsets = {o: sum(cic.in_window(t, o) for t in c2_ts) for o in range(-8, -2)}
    off = max(offsets, key=offsets.get)
    out, excl = [], {"victim_flows_without_c2": 0, "c2_flows_outside_windows": 0}
    for p in victims:
        rows, st = [], []
        for x, m in zip(data[p]["X"], data[p]["meta"], strict=True):
            if cic.C2 in (m[0], m[2]):
                if cic.in_window(m[4], off):
                    rows.append(x)
                    st.append(m[4])
                else:
                    excl["c2_flows_outside_windows"] += 1
            else:
                excl["victim_flows_without_c2"] += 1
        if rows:
            out.append({"name": f"cic2018/{os.path.basename(p)}", "X": np.array(rows), "start": np.array(st, float),
                        "y": np.ones(len(rows), int)})
    for p in others:
        rows, st = [], []
        for x, m in zip(data[p]["X"], data[p]["meta"], strict=True):
            if cic.C2 not in (m[0], m[2]):
                rows.append(x)
                st.append(m[4])
        if rows:
            out.append({"name": f"cic2018/{os.path.basename(p)}", "X": np.array(rows), "start": np.array(st, float),
                        "y": np.zeros(len(rows), int)})
    print(f"  cic2018: {len(out)} labelled captures, offset {off} h", file=sys.stderr, flush=True)
    return out, {"utc_offset_chosen_h": off, "excluded": excl}


def build_training(caps: list[dict]) -> dict:
    """Cap per class per capture (default_rng(1337)), then split each capture's capped flows by start time (last 20 % = calibration)."""
    Xt, yt, Xc, yc, info = [], [], [], [], {}
    for c in caps:
        keep = []
        for cls in (0, 1):
            idx = np.flatnonzero(c["y"] == cls)
            keep.append(idx[cap_idx(len(idx))])
        keep = np.concatenate(keep)
        if len(keep) == 0:
            continue
        X, y, st = c["X"][keep], c["y"][keep], c["start"][keep]
        tr, ca = time_split(st)
        Xt.append(X[tr]); yt.append(y[tr]); Xc.append(X[ca]); yc.append(y[ca])  # noqa: E702
        info[c["name"]] = {"flows_capped": int(len(keep)), "benign": int((y == 0).sum()), "malicious": int((y == 1).sum()),
                           "train": int(len(tr)), "calibration": int(len(ca))}
    return {"Xtr": np.vstack(Xt), "ytr": np.concatenate(yt), "Xcal": np.vstack(Xc), "ycal": np.concatenate(yc), "info": info}


class CalibratedHGB:
    def __init__(self, Xtr, ytr, Xcal, ycal, cols):
        self.cols = cols
        self.m = HistGradientBoostingClassifier(random_state=SEED, class_weight="balanced").fit(Xtr[:, cols], ytr)
        raw = self.m.predict_proba(Xcal[:, cols])[:, 1]
        self.iso = IsotonicRegression(y_min=0.0, y_max=1.0, out_of_bounds="clip").fit(raw, ycal)
        cal = self.iso.predict(raw)
        self.threshold = threshold_at_fpr(cal[ycal == 0], FPR)
        self.cal_benign_fpr = float((cal[ycal == 0] >= self.threshold).mean())

    def score(self, X):
        return self.iso.predict(self.m.predict_proba(X[:, self.cols])[:, 1])


# ---------------------------------------------------------------- main
def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--held-out", default=os.path.join(HOME, "stratosphere"))
    ap.add_argument("--datasets", default=os.path.join(HOME, "datasets"))
    ap.add_argument("--hikari-root", default=os.path.join(HOME, "hikari"))
    ap.add_argument("--cic-root", default=os.path.join(HOME, "cic2018"))
    ap.add_argument("--prereg", default=os.path.join(os.path.dirname(BACKEND), "ci", "prereg", "e3.json"))
    ap.add_argument("--suricata-out", default=None, help="<dir>/<folder>/<capture stem>/eve.json (or <dir>/<stem>/eve.json)")
    ap.add_argument("--cache", default=None, help="cache dir for held-out host flows (default <datasets>/.feature-cache)")
    ap.add_argument("--train-only", action="store_true", help="train + calibrate, report the threshold; never reads held-out data")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    prereg = json.load(open(a.prereg, encoding="utf-8"))
    fams, benign_folders = held_out_layout(prereg)
    folders = [f for v in fams.values() for f in v] + benign_folders
    if set(folders) != set(HOSTS):
        print(f"refusing: prereg folders and HOSTS differ: {sorted(set(folders) ^ set(HOSTS))}", file=sys.stderr)
        return 3
    hashes = amendment_hashes(prereg)
    held_hashes: dict = {}
    if not a.train_only:
        held_hashes, problems = verify_held_out(a.held_out, hashes, folders)
        if problems:
            print("refusing to run: held-out data not verified against the prereg amendment:", file=sys.stderr)
            for p in problems:
                print("  -", p, file=sys.stderr)
            return 3
    # frozen code check
    feat_text = prereg["model"]["features"]
    want_names = re.search(r"FEATURE_NAMES = ([0-9a-f]{64})", feat_text).group(1)
    want_ext = re.search(r"extractor\.py = ([0-9a-f]{64})", feat_text).group(1)
    got_names = hashlib.sha256("\n".join(FEATURE_NAMES).encode()).hexdigest()
    got_ext = sha256(os.path.join(BACKEND, "spectra", "features", "extractor.py"))
    if (got_names, got_ext) != (want_names, want_ext):
        print(f"refusing: feature code differs from the frozen prereg (names {got_names}, extractor {got_ext})", file=sys.stderr)
        return 3

    inputs: dict = {}
    caps = ctu_captures(a.datasets, inputs) + hikari_captures(a.hikari_root, inputs)
    cic_caps, cic_info = cic_captures(a.cic_root, inputs)
    caps += cic_caps
    tr = build_training(caps)
    print(f"training flows {len(tr['ytr'])}, calibration flows {len(tr['ycal'])}", file=sys.stderr, flush=True)
    all_cols = list(range(len(FEATURE_NAMES)))
    hgb = CalibratedHGB(tr["Xtr"], tr["ytr"], tr["Xcal"], tr["ycal"], all_cols)
    rf = RandomForestClassifier(n_estimators=300, random_state=SEED, class_weight="balanced", n_jobs=-1).fit(tr["Xtr"], tr["ytr"])
    ctu_train_benign = np.vstack([c["X"] for c in caps if c["name"][4:] in ctu.TRAIN])
    iso = SpectraDetector(contamination=0.02, random_state=42)
    iso_fit = iso.fit(ctu_train_benign)
    hgb_nodrop = CalibratedHGB(tr["Xtr"], tr["ytr"], tr["Xcal"], tr["ycal"], lofo.KEEP)

    report: dict = {
        "benchmark": "E3 supervised flow model on held-out malware families",
        "kind": "REAL captures. Held-out labels are capture-level (every flow of the named host = malicious, recall is a lower bound); "
                "benign is era-matched but NOT network-matched (a confound). Training labels as in earlier phases. "
                "Supervised model is an evidence signal, not an alert.",
        "prereg": {"path": os.path.abspath(a.prereg), "sha256": sha256(a.prereg)},
        "environment": {"commit": git("rev-parse", "--short", "HEAD"), "python": platform.python_version(),
                        "numpy": np.__version__, "sklearn": __import__("sklearn").__version__, "seed": SEED,
                        "bootstrap": BOOT, "cap_per_class_per_capture": CAP, "calibration_fraction": CAL_FRAC},
        "inputs_sha256": inputs,
        "held_out_sha256": held_hashes,
        "cic2018_labelling": cic_info,
        "training": {"captures": tr["info"], "train_flows": int(len(tr["ytr"])), "calibration_flows": int(len(tr["ycal"])),
                     "calibration_benign": int((tr["ycal"] == 0).sum()), "calibration_malicious": int((tr["ycal"] == 1).sum())},
        "operating_threshold": {"calibrated_probability": hgb.threshold, "target_benign_fpr": FPR,
                                "benign_fpr_on_calibration_slice": hgb.cal_benign_fpr},
        "isolation_forest_fit": iso_fit,
        "dropped_features_for_ablation": [FEATURE_NAMES[i] for i in lofo.DROP],
    }

    # era probe (reported, not gated): HGB separating CTU-Normal 2017 benign from CIC-2018 benign, 5-fold stratified CV
    ctu_b = [c for c in caps if c["name"].startswith("ctu/") and c["name"][4:] in ctu.TRAIN + ctu.TEST_BENIGN]
    cic_b = [c for c in caps if c["name"].startswith("cic2018/") and (c["y"] == 0).all()]
    parts_x, parts_y = [], []
    for grp, lab in ((ctu_b, 0), (cic_b, 1)):
        for c in grp:
            parts_x.append(c["X"][cap_idx(len(c["X"]))])
            parts_y.append(np.full(len(parts_x[-1]), lab))
    Xe, ye = np.vstack(parts_x), np.concatenate(parts_y)
    cv = cross_val_score(HistGradientBoostingClassifier(random_state=SEED, class_weight="balanced"), Xe, ye,
                         cv=StratifiedKFold(5, shuffle=True, random_state=SEED), scoring="roc_auc")
    report["era_probe"] = {"note": "CTU-Normal 2017 training benign (label 0) vs CIC-2018 Bot-day benign (label 1), capped, 5-fold stratified CV; "
                                   "AUC well above 0.5 means capture conditions alone are learnable",
                           "n_ctu": int((ye == 0).sum()), "n_cic": int((ye == 1).sum()),
                           "roc_auc_folds": [float(x) for x in cv], "roc_auc_mean": float(cv.mean())}
    print(f"operating threshold {hgb.threshold:.6f} (calibration benign FPR {hgb.cal_benign_fpr:.4f}); era probe AUC {cv.mean():.4f}")

    if a.train_only:
        report["train_only"] = True
        os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
        json.dump(report, open(a.out, "w", encoding="utf-8"), indent=1)
        print("wrote", a.out)
        return 0

    # ---------------- held-out
    cache = a.cache or os.path.join(a.datasets, ".feature-cache")
    os.makedirs(cache, exist_ok=True)
    warn, counts = [], {}

    def load_folder(folder: str) -> list[dict]:
        host = HOSTS[folder]
        readme = os.path.join(a.held_out, folder, "README.md")
        if not os.path.isfile(readme) or host not in open(readme, encoding="utf-8", errors="replace").read():
            warn.append(f"{folder}: README.md missing or does not mention {host}")
        res = []
        for rel in capture_files(held_hashes, folder):
            d = flows_cached(os.path.join(a.held_out, rel), held_hashes[rel], cache, host)
            idx = cap_idx(len(d["X"]))
            counts[rel] = {"host": host, "flows_in_capture": d["n_total"], "host_flows": int(len(d["X"])), "capped": int(len(idx))}
            res.append({"rel": rel, "X": d["X"][idx], "tup": d["tup"][idx]})
            print(f"  held-out {rel}: {len(d['X'])} host flows -> {len(idx)}", file=sys.stderr, flush=True)
        return res

    benign = [c for f in benign_folders for c in load_folder(f)]
    Xn = np.vstack([c["X"] for c in benign])
    models_neg = {"hgb": hgb.score(Xn), "rf": rf.predict_proba(Xn)[:, 1], "iso": np.asarray(iso._raw(Xn), float)}
    nod_neg = hgb_nodrop.score(Xn)
    per_family, passes = {}, []
    for fam, flds in fams.items():
        pos = [c for f in flds for c in load_folder(f)]
        Xp = np.vstack([c["X"] for c in pos])
        scores_p = {"hgb": hgb.score(Xp), "rf": rf.predict_proba(Xp)[:, 1], "iso": np.asarray(iso._raw(Xp), float)}
        scores = {m: (scores_p[m], models_neg[m]) for m in KINDS}
        boot = paired_bootstrap(scores)
        res = family_result(scores, hgb.threshold, boot)
        nod = family_result({"hgb": (hgb_nodrop.score(Xp), nod_neg), "rf": scores["rf"], "iso": scores["iso"]}, hgb_nodrop.threshold, None)
        res["ablation_hgb_without_tls_port_features"] = {k: nod["hgb"][k] for k in ("recall_at_fpr_1pct", "fpr_reached", "roc_auc")}
        res["captures"] = [c["rel"] for c in pos]
        res["host_score_max_hgb"] = {c["rel"]: float(hgb.score(c["X"]).max()) for c in pos}
        if a.suricata_out:
            res["suricata_et_rules_only"] = suricata_counts(a.suricata_out, pos, benign)
        per_family[fam] = res
        passes.append(res["passes"])
        d = res["paired_diff_hgb_minus_iso"]
        print(f"{fam}: HGB r@1% {res['hgb']['recall_at_fpr_1pct']:.3f}  RF {res['rf']['recall_at_fpr_1pct']:.3f}  "
              f"IF {res['iso']['recall_at_fpr_1pct']:.3f}  diff {d['point']:.3f} CI {d['ci95'][0]:.3f}..{d['ci95'][1]:.3f}  "
              f"AUC HGB {res['hgb']['roc_auc']:.3f}  pass={res['passes']}")
    report["benign_host_score_max_hgb"] = {c["rel"]: float(hgb.score(c["X"]).max()) for c in benign}
    report["held_out_counts"] = counts
    report["e3_a3_tail_tolerated"] = {os.path.relpath(k, a.held_out): v for k, v in TAIL_TOLERATED.items()}
    report["host_readme_warnings"] = warn
    report["per_family"] = per_family
    report["gate"] = {"rule": "PASS iff >= 2 families have paired-bootstrap CI of recall@1%FPR(HGB)-recall@1%FPR(IF) lower bound > 0 "
                              "AND HGB recall@1%FPR >= 0.5", "families_passing": [f for f, p in zip(per_family, passes, strict=True) if p],
                      "n_passing": int(sum(passes)), "PASS": bool(sum(passes) >= 2)}
    if not a.suricata_out:
        report["suricata_et_rules_only"] = "not run"
    cf, rel_name = COBALT
    rel = f"{cf}/{rel_name}"
    path = os.path.join(a.held_out, rel)
    if rel in held_hashes and os.path.isfile(path):
        report["cobalt_345_1_labelled_flows_check"] = label_shares(path, HOSTS[cf])
    else:
        report["cobalt_345_1_labelled_flows_check"] = f"skipped: {rel} not in the amendment's capture_sha256 (not hashed) or missing"
    report["era_probe_note"] = "see era_probe"
    for w in warn:
        print("WARNING:", w)
    print(f"GATE: {'PASS' if report['gate']['PASS'] else 'FAIL'} ({report['gate']['n_passing']} of {len(fams)} families pass)")
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    json.dump(report, open(a.out, "w", encoding="utf-8"), indent=1)
    print("wrote", a.out)
    return 0


def suricata_counts(sdir: str, pos: list[dict], benign: list[dict]) -> dict:
    def share(caps: list[dict]) -> dict:
        hit = tot = missing = 0
        for c in caps:
            folder, fn = c["rel"].split("/", 1)
            stem = fn.rsplit(".", 1)[0]
            eve = os.path.join(sdir, folder, stem, "eve.json")
            if not os.path.isfile(eve):
                eve = os.path.join(sdir, stem, "eve.json")
            missing += not os.path.isfile(eve)
            hits = hik.suricata_hits(eve, rules_only=True)
            hit += sum(1 for t in c["tup"] if split_tuple(t) in hits)
            tot += len(c["tup"])
        return {"flows_alerted": hit, "flows": tot, "rate": hit / tot if tot else None,
                "captures_without_eve_json": missing}
    return {"malicious": share(pos), "benign": share(benign)}


if __name__ == "__main__":
    raise SystemExit(main())
