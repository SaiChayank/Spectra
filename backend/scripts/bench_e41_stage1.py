"""E4.1 stage 1 (ci/prereg/e41.json, stage1_development): choose window length and combiner on DEVELOPMENT data only.

Development data (already used as tests earlier, now burned): the 6 CTU-Mixed captures of E3.1 (hosts, infection and
disinfection instants and hashes from amendment E31-D1 of ci/prereg/e31.json) and the 6 CTU-Normal benign captures of
E3 (hosts from bench_e3.HOSTS, hashes from E3-A2 of ci/prereg/e3.json). Never touches CTU-SME-11.

Windows: negative = window ends at or before the infection instant; positive = starts at or after it (and ends at or
before disinfection, Mixed-1); windows straddling an instant and Mixed-1 control windows are excluded. Benign captures:
every scored window is negative. Selection: mean window ROC-AUC over the mixed captures that have scored windows of
both classes; ties go to the earlier grid entry. Threshold: lowest score with <= 1 alert per host-day over all scored
negative windows of all development captures.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench_e3 as e3  # noqa: E402
import e41_core as core  # noqa: E402

REPO = os.path.dirname(e3.BACKEND)
GRID = [(w, c) for w in (300.0, 900.0, 3600.0) for c in ("max", "sum")]
MIXED = ("CTU-Mixed-Capture-1", "CTU-Mixed-Capture-2", "CTU-Mixed-Capture-3",
         "CTU-Mixed-Capture-4", "CTU-Mixed-Capture-5", "CTU-Mixed-Capture-7")
BENIGN = ("CTU-Normal-22", "CTU-Normal-25", "CTU-Normal-29", "CTU-Normal-30", "CTU-Normal-31", "CTU-Normal-32")


def amendment(path: str, key: str) -> dict:
    for am in json.load(open(path, encoding="utf-8"))["amendments"]:
        if key in am:
            return am
    raise SystemExit(f"no amendment with {key} in {path}")


def records_cached(path: str, digest: str, host: str, cache: str) -> dict:
    key = os.path.join(cache, f"{digest}.{host}.e41.npz")
    if os.path.isfile(key):
        d = np.load(key, allow_pickle=False)
        return {k: d[k] for k in d.files}
    rec = core.flow_records(e3.collect_flows_e3(path), host)
    np.savez(key, **rec)
    return rec


def window_labels(starts: np.ndarray, width: float, inst: float | None, dis: float | None) -> np.ndarray:
    """0 negative, 1 positive, -1 excluded."""
    lab = np.full(len(starts), -1)
    if inst is None:
        return np.zeros(len(starts), int)
    end = starts + width
    lab[end <= inst] = 0
    pos = starts >= inst
    if dis is not None:
        pos &= end <= dis
    lab[pos] = 1
    return lab


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--mixed-root", default=os.path.join(e3.HOME, "stratosphere_mixed"))
    ap.add_argument("--strat-root", default=os.path.join(e3.HOME, "stratosphere"))
    ap.add_argument("--cache", default=os.path.join(e3.HOME, "datasets", ".feature-cache"))
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    d31 = amendment(os.path.join(REPO, "ci", "prereg", "e31.json"), "infection_instant_pcap_s")
    d3 = amendment(os.path.join(REPO, "ci", "prereg", "e3.json"), "capture_sha256")
    caps = []
    for c in MIXED:
        rel = next(r for r in d31["capture_sha256"] if r.startswith(c + "/") and r.endswith(".pcap"))
        caps.append({"name": c, "path": os.path.join(a.mixed_root, rel), "sha": d31["capture_sha256"][rel], "host": d31["infected_host"][c],
                     "inst": float(d31["infection_instant_pcap_s"][c]), "dis": d31.get("disinfection_instant_pcap_s", {}).get(c)})
    for c in BENIGN:
        rel = next(r for r in d3["capture_sha256"] if r.startswith(c + "/"))
        caps.append({"name": c, "path": os.path.join(a.strat_root, rel), "sha": d3["capture_sha256"][rel], "host": e3.HOSTS[c],
                     "inst": None, "dis": None})
    for c in caps:
        if e3.sha256(c["path"]) != c["sha"]:
            print(f"refusing: {c['path']} SHA-256 differs from its amendment", file=sys.stderr)
            return 3
        c["rec"] = records_cached(c["path"], c["sha"], c["host"], a.cache)
        print(f"  {c['name']}: {len(c['rec']['start'])} flows started by {c['host']}", file=sys.stderr, flush=True)

    settings = []
    for width, comb in GRID:
        per, neg_all, neg_hours = {}, [], 0.0
        for c in caps:
            st = c["rec"]["start"]
            if len(st) == 0:
                continue
            t0, t_end = float(st.min()), float(st.max())
            cnt, starts = core.window_counts(c["rec"], width, t0, t_end)
            sc = core.window_scores(cnt, starts, width, t0, comb)
            lab = window_labels(starts, width, c["inst"], c["dis"])
            ok = np.isfinite(sc)
            neg, pos = sc[ok & (lab == 0)], sc[ok & (lab == 1)]
            neg_all.append(neg)
            neg_hours += len(neg) * width / 3600.0
            per[c["name"]] = {"scored_neg_windows": int(len(neg)), "scored_pos_windows": int(len(pos)),
                              "window_auc": e3.auc_fast(pos, neg) if len(pos) and len(neg) else None, "_neg": neg, "_pos": pos}
        aucs = [per[m]["window_auc"] for m in MIXED if m in per and per[m]["window_auc"] is not None]
        neg_all = np.concatenate(neg_all)
        thr = core.threshold_per_host_day(neg_all, neg_hours)
        for v in per.values():
            v["alerts_neg"] = int((v["_neg"] >= thr).sum())
            v["alerts_pos"] = int((v["_pos"] >= thr).sum())
            del v["_neg"], v["_pos"]
        s = {"window_s": width, "combiner": comb, "selection_metric_mean_auc": float(np.mean(aucs)) if aucs else None,
             "captures_in_metric": [m for m in MIXED if m in per and per[m]["window_auc"] is not None],
             "threshold": thr, "neg_window_hours": neg_hours, "false_alerts_per_host_day": float((neg_all >= thr).sum() / (neg_hours / 24.0)),
             "per_capture": per}
        settings.append(s)
        print(f"window {width:.0f}s {comb}: mean AUC {s['selection_metric_mean_auc']} over {s['captures_in_metric']}  thr {thr:.4f}", flush=True)

    best = max(range(len(settings)), key=lambda i: (settings[i]["selection_metric_mean_auc"] or -1, -i))
    chosen = settings[best]
    report = {
        "benchmark": "E4.1 stage 1: per-host change detector setting chosen on development data only",
        "environment": {"commit": e3.git("rev-parse", "--short", "HEAD"), "python": platform.python_version(), "numpy": np.__version__},
        "prereg_sha256": e3.sha256(os.path.join(REPO, "ci", "prereg", "e41.json")),
        "development_captures": {c["name"]: {"sha256": c["sha"], "host": c["host"], "flows_started": int(len(c["rec"]["start"]))} for c in caps},
        "settings": settings,
        "selected": {"window_s": chosen["window_s"], "combiner": chosen["combiner"], "threshold": chosen["threshold"]},
    }
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    json.dump(report, open(a.out, "w"), indent=1)
    print(f"SELECTED window {chosen['window_s']:.0f}s combiner {chosen['combiner']} threshold {chosen['threshold']:.6f}; wrote {a.out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
