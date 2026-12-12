"""E3.1 stage 2: score the selected scorer once on the held-out mixed captures (ci/prereg/e31.json).

Refuses to run unless (1) amendment E31-S1 names the selected scorer and its threshold, (2) a data amendment with a
"capture_sha256" map, "infected_host" and "infection_instant_pcap_s" covers every held-out capture and every pcap
hash matches, and (3) the feature code matches the frozen hashes. Training data and models are exactly those of
bench_e3.py / bench_e31_select.py. Labels per capture (infected host's flows only): negative = flow ends before the
infection instant; positive = flow starts at or after it (and before disinfection, Mixed-1); control (Mixed-1) =
starts at or after disinfection; flows spanning an instant are dropped.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench_e3 as e3  # noqa: E402
import bench_hikari as hik  # noqa: E402
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier  # noqa: E402

from spectra.ml.model import SpectraDetector  # noqa: E402

CAPTURES = ("CTU-Mixed-Capture-1", "CTU-Mixed-Capture-2", "CTU-Mixed-Capture-3",
            "CTU-Mixed-Capture-4", "CTU-Mixed-Capture-5", "CTU-Mixed-Capture-7")
GATE_MIN_CAPTURES = 4
RATE_FACTOR = 2.0


def find_amendment(prereg: dict, key: str) -> dict | None:
    for am in prereg.get("amendments", []):
        if isinstance(am, dict) and key in am:
            return am
    return None


def split_labels(start: np.ndarray, end: np.ndarray, inst: float, dis: float | None) -> dict:
    """Boolean masks: neg (ends before inst), pos (starts in [inst, dis)), control (starts >= dis)."""
    neg = end < inst
    pos = start >= inst
    ctrl = np.zeros(len(start), bool)
    if dis is not None:
        ctrl = start >= dis
        pos = pos & (start < dis)
    return {"neg": neg, "pos": pos, "control": ctrl}


def auc_ci(pos: np.ndarray, neg: np.ndarray, b: int = e3.BOOT, seed: int = e3.SEED) -> dict:
    if len(pos) == 0 or len(neg) == 0:
        return {"roc_auc": None, "roc_auc_ci95": None}
    r = np.random.default_rng(seed)
    v = np.array([e3.auc_fast(pos[r.integers(0, len(pos), len(pos))], neg[r.integers(0, len(neg), len(neg))]) for _ in range(b)])
    return {"roc_auc": e3.auc_fast(pos, neg), "roc_auc_ci95": e3.pct_ci(v)}


def rates(score: np.ndarray, thr: float, mask: np.ndarray, t0: float, t1: float) -> dict:
    alerts = int((score[mask] >= thr).sum())
    hours = max(t1 - t0, 0.0) / 3600.0
    n = int(mask.sum())
    return {"flows": n, "alerts": alerts, "share": alerts / n if n else None, "hours": hours,
            "alerts_per_hour": alerts / hours if hours > 0 else None}


def gate_capture(auc: dict, pre: dict, post: dict) -> bool:
    lo_ok = auc["roc_auc_ci95"] is not None and auc["roc_auc_ci95"][0] > 0.5
    pr, po = pre["alerts_per_hour"], post["alerts_per_hour"]
    rate_ok = pr is not None and po is not None and po > 0 and po >= RATE_FACTOR * pr
    return bool(lo_ok and rate_ok)


def host_flows(path: str, digest: str, cache: str, host: str) -> dict:
    key = os.path.join(cache, f"{digest}.{host}.e31.npz")
    if os.path.isfile(key):
        d = np.load(key, allow_pickle=False)
        return {k: d[k] for k in ("X", "start", "end", "tup")}
    flows = [f for f in e3.collect_flows_e3(path) if host in (f.src_ip, f.dst_ip)]
    X = e3.flows_to_matrix(flows) if flows else np.empty((0, len(e3.FEATURE_NAMES)))
    d = {"X": X, "start": np.array([float(f.start_ts) for f in flows]), "end": np.array([float(f.last_ts) for f in flows]),
         "tup": np.array([f"{f.src_ip}|{int(f.src_port)}|{f.dst_ip}|{int(f.dst_port)}" for f in flows], dtype="U120")}
    np.savez(key, **d)
    return d


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--held-out", default=os.path.join(e3.HOME, "stratosphere_mixed"))
    ap.add_argument("--datasets", default=os.path.join(e3.HOME, "datasets"))
    ap.add_argument("--hikari-root", default=os.path.join(e3.HOME, "hikari"))
    ap.add_argument("--cic-root", default=os.path.join(e3.HOME, "cic2018"))
    ap.add_argument("--prereg", default=os.path.join(os.path.dirname(e3.BACKEND), "ci", "prereg", "e31.json"))
    ap.add_argument("--suricata-out", default=None, help="<dir>/<folder>/<pcap stem>/eve.json")
    ap.add_argument("--cache", default=None)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    prereg = json.load(open(a.prereg, encoding="utf-8"))
    s1 = find_amendment(prereg, "selected")
    dam = find_amendment(prereg, "capture_sha256")
    if not s1 or not dam:
        print("refusing: prereg lacks the stage 1 amendment or the data amendment", file=sys.stderr)
        return 3
    chosen, thr_frozen = s1["selected"], float(s1["operating_threshold"])
    problems = []
    pcaps = {}
    for c in CAPTURES:
        rels = [r for r in dam["capture_sha256"] if r.startswith(c + "/") and r.endswith(".pcap")]
        if len(rels) != 1:
            problems.append(f"{c}: expected exactly one pcap in the amendment, found {rels}")
            continue
        p = os.path.join(a.held_out, rels[0])
        if not os.path.isfile(p) or e3.sha256(p) != dam["capture_sha256"][rels[0]]:
            problems.append(f"{rels[0]}: missing or SHA-256 mismatch")
        pcaps[c] = rels[0]
        for k in ("infected_host", "infection_instant_pcap_s"):
            if c not in dam.get(k, {}):
                problems.append(f"{c}: no {k} in the data amendment")
    ft = prereg["model"]["features"]
    want = (re.search(r"FEATURE_NAMES = ([0-9a-f]{64})", ft).group(1), re.search(r"extractor\.py = ([0-9a-f]{64})", ft).group(1))
    got = (hashlib.sha256("\n".join(e3.FEATURE_NAMES).encode()).hexdigest(),
           e3.sha256(os.path.join(e3.BACKEND, "spectra", "features", "extractor.py")))
    if got != want:
        problems.append("feature code differs from the frozen prereg")
    if problems:
        print("refusing to run:", *problems, sep="\n  - ", file=sys.stderr)
        return 3

    inputs: dict = {}
    caps = e3.ctu_captures(a.datasets, inputs) + e3.hikari_captures(a.hikari_root, inputs)
    cic_caps, _ = e3.cic_captures(a.cic_root, inputs)
    caps += cic_caps
    tr = e3.build_training(caps)
    models = {
        "RF": RandomForestClassifier(n_estimators=300, random_state=e3.SEED, class_weight="balanced", n_jobs=-1).fit(tr["Xtr"], tr["ytr"]),
        "HGB_raw": HistGradientBoostingClassifier(random_state=e3.SEED, class_weight="balanced").fit(tr["Xtr"], tr["ytr"]),
    }
    hgb_iso = e3.CalibratedHGB(tr["Xtr"], tr["ytr"], tr["Xcal"], tr["ycal"], list(range(len(e3.FEATURE_NAMES))))
    iso = SpectraDetector(contamination=0.02, random_state=42)
    iso_fit = iso.fit(np.vstack([c["X"] for c in caps if c["name"][4:] in e3.ctu.TRAIN]))
    scorers = {"RF": lambda X: models["RF"].predict_proba(X)[:, 1], "HGB_raw": lambda X: models["HGB_raw"].predict_proba(X)[:, 1],
               "HGB_iso": hgb_iso.score, "IF": lambda X: np.asarray(iso._raw(X), float)}
    thresholds = {k: e3.threshold_at_fpr(scorers[k](tr["Xcal"])[tr["ycal"] == 0], e3.FPR) for k in ("RF", "HGB_raw", "HGB_iso")}
    thresholds["IF"] = float(iso_fit["threshold"]) if "threshold" in iso_fit else None
    # E31-A2: E31-S1 records the threshold rounded to 6 decimals; the stage 1 evidence file holds the full value.
    ev = json.load(open(os.path.join(os.path.dirname(e3.BACKEND), "docs", "evidence", "2026-12-12", "bench", "e31-stage1.json")))
    thr_full = float(ev["operating_threshold"]["score"])
    if round(thresholds[chosen], 6) != round(thr_frozen, 6) or abs(thresholds[chosen] - thr_full) > 1e-12:
        print(f"refusing: recomputed {chosen} threshold {thresholds[chosen]} != frozen {thr_frozen} / {thr_full}", file=sys.stderr)
        return 3
    print(f"training flows {len(tr['ytr'])}; {chosen} threshold {thr_frozen:.6f} reproduced", file=sys.stderr, flush=True)

    cache = a.cache or os.path.join(a.datasets, ".feature-cache")
    os.makedirs(cache, exist_ok=True)
    per: dict = {}
    pooled = {k: {"pos": [], "neg": []} for k in scorers}
    for c in CAPTURES:
        host, inst = dam["infected_host"][c], float(dam["infection_instant_pcap_s"][c])
        dis = dam.get("disinfection_instant_pcap_s", {}).get(c)
        d = host_flows(os.path.join(a.held_out, pcaps[c]), dam["capture_sha256"][pcaps[c]], cache, host)
        m = split_labels(d["start"], d["end"], inst, dis)
        t_first, t_last = float(d["start"].min()), float(d["start"].max())
        res = {"host": host, "flows": int(len(d["start"])), "negatives": int(m["neg"].sum()), "positives": int(m["pos"].sum()),
               "control": int(m["control"].sum()), "dropped_spanning": int(len(d["start"]) - m["neg"].sum() - m["pos"].sum() - m["control"].sum()),
               "pre_hours": (inst - t_first) / 3600, "post_hours": ((dis if dis else t_last) - inst) / 3600, "scorers": {}}
        for k, f in scorers.items():
            s = f(d["X"]) if len(d["X"]) else np.empty(0)
            r = auc_ci(s[m["pos"]], s[m["neg"]])
            pooled[k]["pos"].append(s[m["pos"]]); pooled[k]["neg"].append(s[m["neg"]])  # noqa: E702
            if thresholds[k] is not None:
                r["pre"] = rates(s, thresholds[k], m["neg"], t_first, inst)
                r["post"] = rates(s, thresholds[k], m["pos"], inst, dis if dis else t_last)
                if dis is not None:
                    r["control"] = rates(s, thresholds[k], m["control"], dis, t_last)
                    r["control_vs_negative_auc"] = auc_ci(s[m["control"]], s[m["neg"]])
            res["scorers"][k] = r
        res["passes"] = gate_capture(res["scorers"][chosen], res["scorers"][chosen]["pre"], res["scorers"][chosen]["post"])
        if a.suricata_out:
            stem = os.path.basename(pcaps[c]).rsplit(".", 1)[0]
            eve = os.path.join(a.suricata_out, c, stem, "eve.json")
            hits = hik.suricata_hits(eve, rules_only=True) if os.path.isfile(eve) else set()
            al = np.array([e3.split_tuple(t) in hits for t in d["tup"]], bool)
            res["suricata_et_rules_only"] = {"eve_json_found": os.path.isfile(eve), **{g: {"flows": int(m[g].sum()), "alerted": int((al & m[g]).sum())} for g in ("neg", "pos", "control")}}
        per[c] = res
        sc = res["scorers"][chosen]
        print(f"{c}: n {res['negatives']}/{res['positives']}  AUC {sc['roc_auc']}  CI {sc['roc_auc_ci95']}  "
              f"pre {sc['pre']['alerts_per_hour']}/h post {sc['post']['alerts_per_hour']}/h  pass={res['passes']}", flush=True)

    pooled_res = {}
    for k in scorers:
        p, n = np.concatenate(pooled[k]["pos"]), np.concatenate(pooled[k]["neg"])
        rr, ff = e3.recall_fast(p, n)
        pooled_res[k] = {"recall_at_fpr_1pct": rr, "fpr_reached": ff, "roc_auc": e3.auc_fast(p, n)}
    n_pass = sum(per[c]["passes"] for c in CAPTURES)
    report = {
        "benchmark": "E3.1 stage 2: selected supervised scorer on same-host before/after-infection captures",
        "kind": "REAL captures (Stratosphere CTU-Mixed). Labels by infection time only: positives are a mixture of malware and the user's normal traffic; before vs after also differs in time of day.",
        "prereg": {"path": os.path.abspath(a.prereg), "sha256": e3.sha256(a.prereg)},
        "environment": {"commit": e3.git("rev-parse", "--short", "HEAD"), "python": platform.python_version(),
                        "numpy": np.__version__, "sklearn": __import__("sklearn").__version__, "seed": e3.SEED, "bootstrap": e3.BOOT},
        "inputs_sha256": inputs, "selected": chosen, "thresholds": thresholds, "isolation_forest_fit": iso_fit,
        "per_capture": per, "pooled_recall_at_fpr_1pct": pooled_res,
        "gate": {"rule": f"PASS iff on >= {GATE_MIN_CAPTURES} of {len(CAPTURES)} captures the {chosen} ROC-AUC CI lower bound > 0.5 AND post-infection alerts per hour >= {RATE_FACTOR}x pre-infection (and > 0)",
                 "captures_passing": [c for c in CAPTURES if per[c]["passes"]], "n_passing": n_pass, "PASS": n_pass >= GATE_MIN_CAPTURES},
    }
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    json.dump(report, open(a.out, "w"), indent=1)
    print(f"GATE: {'PASS' if report['gate']['PASS'] else 'FAIL'} ({n_pass} of {len(CAPTURES)} captures)\nwrote {a.out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
