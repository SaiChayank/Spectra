"""E3.1 stage 1: choose the supervised scorer on TRAINING data only (ci/prereg/e31.json, stage1_selection).

Candidates (library defaults, no search): RF, HGB_raw, HGB_iso (the E3 model). Training data, caps and the time-later
20 % calibration slice are exactly those of bench_e3.py. Selection: GroupKFold(5) by source capture over the training
part (calibration slice not used), pooled out-of-fold recall at 1 % FPR (ties never split), tie-break pooled OOF ROC-AUC.
Inside a fold, HGB_iso's isotonic step is fitted on the calibration-slice flows of the held-in captures only, so no
flow of the held-out fold's captures informs it.
Then the selected scorer is refitted on the whole training part and its operating threshold (lowest score with
<= 1 % benign FPR on the calibration slice) is fixed. Never reads held-out data.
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
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier  # noqa: E402
from sklearn.isotonic import IsotonicRegression  # noqa: E402
from sklearn.model_selection import GroupKFold  # noqa: E402

CANDIDATES = ("RF", "HGB_raw", "HGB_iso")


def build_training_grouped(caps: list[dict]) -> dict:
    """bench_e3.build_training, plus the source-capture index of every row."""
    Xt, yt, gt, Xc, yc, gc = [], [], [], [], [], []
    for gi, c in enumerate(caps):
        keep = []
        for cls in (0, 1):
            idx = np.flatnonzero(c["y"] == cls)
            keep.append(idx[e3.cap_idx(len(idx))])
        keep = np.concatenate(keep)
        if len(keep) == 0:
            continue
        X, y, st = c["X"][keep], c["y"][keep], c["start"][keep]
        tr, ca = e3.time_split(st)
        Xt.append(X[tr]); yt.append(y[tr]); gt.append(np.full(len(tr), gi))  # noqa: E702
        Xc.append(X[ca]); yc.append(y[ca]); gc.append(np.full(len(ca), gi))  # noqa: E702
    return {"Xtr": np.vstack(Xt), "ytr": np.concatenate(yt), "gtr": np.concatenate(gt),
            "Xcal": np.vstack(Xc), "ycal": np.concatenate(yc), "gcal": np.concatenate(gc)}


def fit_score(kind: str, Xtr, ytr, Xcal, ycal, Xte):
    """Fit candidate `kind`; return (scores on Xte, scores on Xcal)."""
    if kind == "RF":
        m = RandomForestClassifier(n_estimators=300, random_state=e3.SEED, class_weight="balanced", n_jobs=-1).fit(Xtr, ytr)
        return m.predict_proba(Xte)[:, 1], m.predict_proba(Xcal)[:, 1]
    m = HistGradientBoostingClassifier(random_state=e3.SEED, class_weight="balanced").fit(Xtr, ytr)
    te, ca = m.predict_proba(Xte)[:, 1], m.predict_proba(Xcal)[:, 1]
    if kind == "HGB_raw":
        return te, ca
    iso = IsotonicRegression(y_min=0.0, y_max=1.0, out_of_bounds="clip").fit(ca, ycal)
    return iso.predict(te), iso.predict(ca)


def select(results: dict) -> str:
    """Highest pooled OOF recall at 1 % FPR; tie-break pooled OOF ROC-AUC; then candidate order."""
    return max(CANDIDATES, key=lambda k: (results[k]["oof_recall_at_fpr_1pct"], results[k]["oof_roc_auc"], -CANDIDATES.index(k)))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--datasets", default=os.path.join(e3.HOME, "datasets"))
    ap.add_argument("--hikari-root", default=os.path.join(e3.HOME, "hikari"))
    ap.add_argument("--cic-root", default=os.path.join(e3.HOME, "cic2018"))
    ap.add_argument("--prereg", default=os.path.join(os.path.dirname(e3.BACKEND), "ci", "prereg", "e31.json"))
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    import hashlib
    import re
    prereg = json.load(open(a.prereg, encoding="utf-8"))
    ft = prereg["model"]["features"]
    want = (re.search(r"FEATURE_NAMES = ([0-9a-f]{64})", ft).group(1), re.search(r"extractor\.py = ([0-9a-f]{64})", ft).group(1))
    got = (hashlib.sha256("\n".join(e3.FEATURE_NAMES).encode()).hexdigest(),
           e3.sha256(os.path.join(e3.BACKEND, "spectra", "features", "extractor.py")))
    if got != want:
        print(f"refusing: feature code differs from the frozen prereg {got}", file=sys.stderr)
        return 3

    inputs: dict = {}
    caps = e3.ctu_captures(a.datasets, inputs) + e3.hikari_captures(a.hikari_root, inputs)
    cic_caps, _ = e3.cic_captures(a.cic_root, inputs)
    caps += cic_caps
    d = build_training_grouped(caps)
    print(f"training flows {len(d['ytr'])}, calibration flows {len(d['ycal'])}, groups {len(np.unique(d['gtr']))}", file=sys.stderr, flush=True)

    folds = list(GroupKFold(n_splits=5).split(d["Xtr"], d["ytr"], d["gtr"]))
    results: dict = {}
    for kind in CANDIDATES:
        oof = np.full(len(d["ytr"]), np.nan)
        per_fold = []
        for k, (tri, tei) in enumerate(folds):
            held_in = np.isin(d["gcal"], np.unique(d["gtr"][tri]))
            te, _ = fit_score(kind, d["Xtr"][tri], d["ytr"][tri], d["Xcal"][held_in], d["ycal"][held_in], d["Xtr"][tei])
            oof[tei] = te
            yte = d["ytr"][tei]
            fr = {"fold": k, "n_pos": int(yte.sum()), "n_neg": int((yte == 0).sum())}
            if fr["n_pos"] and fr["n_neg"]:
                r, f = e3.recall_fast(te[yte == 1], te[yte == 0])
                fr.update(recall_at_fpr_1pct=r, fpr_reached=f, roc_auc=e3.auc_fast(te[yte == 1], te[yte == 0]))
            per_fold.append(fr)
            print(f"  {kind} fold {k}: {fr}", file=sys.stderr, flush=True)
        y = d["ytr"]
        r, f = e3.recall_fast(oof[y == 1], oof[y == 0])
        results[kind] = {"oof_recall_at_fpr_1pct": r, "oof_fpr_reached": f, "oof_roc_auc": e3.auc_fast(oof[y == 1], oof[y == 0]),
                         "oof_distinct_scores": int(len(np.unique(oof))), "folds": per_fold}
        print(f"{kind}: OOF recall@1%FPR {r:.4f} (fpr {f:.4f}) AUC {results[kind]['oof_roc_auc']:.4f}", flush=True)

    chosen = select(results)
    _, cal = fit_score(chosen, d["Xtr"], d["ytr"], d["Xcal"], d["ycal"], d["Xcal"][:1])
    thr = e3.threshold_at_fpr(cal[d["ycal"] == 0], e3.FPR)
    report = {
        "benchmark": "E3.1 stage 1: learner selection on training data only",
        "prereg": {"path": os.path.abspath(a.prereg), "sha256": e3.sha256(a.prereg)},
        "environment": {"commit": e3.git("rev-parse", "--short", "HEAD"), "python": platform.python_version(),
                        "numpy": np.__version__, "sklearn": __import__("sklearn").__version__, "seed": e3.SEED},
        "inputs_sha256": inputs,
        "training": {"train_flows": int(len(d["ytr"])), "calibration_flows": int(len(d["ycal"])),
                     "groups": int(len(np.unique(d["gtr"]))), "group_names": [c["name"] for c in caps]},
        "selection": {"procedure": "GroupKFold(5) by source capture, pooled out-of-fold recall at 1 % FPR, tie-break ROC-AUC",
                      "candidates": results, "selected": chosen},
        "operating_threshold": {"scorer": chosen, "score": float(thr), "target_benign_fpr": e3.FPR,
                                "benign_fpr_on_calibration_slice": float((cal[d["ycal"] == 0] >= thr).mean())},
    }
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    json.dump(report, open(a.out, "w"), indent=1)
    print(f"SELECTED {chosen}; threshold {thr:.6f}; wrote {a.out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
