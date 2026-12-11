#!/usr/bin/env python
"""E4.0 held-out set C: fusion (beacon x rarity) vs E21 alone, E22 alone, B1 and RITA (ci/prereg/e4.json, amendment C1).

    cd backend
    python scripts/bench_fusion_e4.py --run ~/Projects/Spectra_bench_data/setc/<run-id> --out <json> [--skip-rita] [--dry-run-ok]

Written before the set C traffic existed; nothing here is fitted to data.
* Refuses a run with VOID.txt, and (unless --dry-run-ok) a run failing the set B completeness checks (full duration, no suspend,
  heartbeats present); client error count is reported.  SHA-256 of every pcap and the manifest go into the output.
* Flow metadata per host pcap (tolerant reader, cached by SHA-256; no payload kept).
* E21: scorer v2a1 per (host, SNI-or-IP) pair exactly as bench_beacon_v2_setb.spectra_pairs (one tracker per host capture,
  internal 203.0.113.128/25, empty allow-list, a pair's score is its last verdict, 0 without one).
* E22: rarity.score_window over all 24 hosts' flows; fusion: spectra.modules.corr.fusion.fuse.
* B1 as in e22.json; B2 RITA v5.1.2 final_score per host (e22.json amendment A2 query) on one database holding all 24 hosts:
  Zeek 7.0.5 per host pcap, logs merged per type (header of the first file, data lines of all), imported with the set B RITA
  config override (internal subnet 203.0.113.128/25).
* Unit = host; positives = manifest labels.  Metric of the gate: recall at <= 1 false host = recall_at_fpr(pos, neg, 1/negatives)
  (rule "flag if score >= t", ties never split, so a positive tied with a negative above budget counts as missed).
  Gate: fused recall >= 0.8 AND strictly greater than E21 alone, E22 alone and RITA.  Also ROC-AUC with bootstrap CI, alerts.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import bench_beacon_v2_cic as cicv2  # noqa: E402
import bench_beacon_v2_setb as setb  # noqa: E402
import bench_cic2018 as cic  # noqa: E402
import bench_rarity_e22 as e22  # noqa: E402

from spectra.eval.metrics import recall_at_fpr, score_metrics  # noqa: E402
from spectra.modules.corr.fusion import fuse  # noqa: E402
from spectra.modules.corr.rarity import score_window  # noqa: E402

INTERNAL = setb.INTERNAL
SEED, BOOT = 1337, 1000
ZEEK_IMG = "zeek/zeek:7.0.5"


def zeek_logs(run: str, hosts: list[str], zdir: str) -> str:
    """Zeek per host pcap (skipped when done), then one merged directory for RITA; returns the merged path."""
    for h in hosts:
        out = os.path.join(zdir, h)
        if not os.path.isfile(os.path.join(out, "conn.log")):
            os.makedirs(out, exist_ok=True)
            subprocess.run(["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{run}:/pcaps:ro",
                            "-v", f"{out}:/out", "-w", "/out", ZEEK_IMG, "zeek", "-C", "-r", f"/pcaps/{h}.pcap"],
                           capture_output=True, check=False)
    merged = os.path.join(zdir, "merged")
    os.makedirs(merged, exist_ok=True)
    for kind in ("conn", "dns", "ssl", "http", "open_conn"):
        files = [f for h in hosts if os.path.isfile(f := os.path.join(zdir, h, f"{kind}.log"))]
        if not files:
            continue
        with open(os.path.join(merged, f"{kind}.log"), "w") as o:
            for ln in open(files[0]):
                if ln.startswith("#") and not ln.startswith("#close"):
                    o.write(ln)
            for f in files:
                o.writelines(ln for ln in open(f) if not ln.startswith("#"))
    return merged


def rita_import(rita: str, logs: str, db: str) -> None:
    if setb.rc.ch(rita, f"select count() from system.databases where name='{db}'")[0][0] != "0":
        return
    subprocess.run(["docker", "compose", *setb.rita_setb_files(rita), "run", "--rm", "rita", "import", "--database", db,
                    "--logs", "/logs", "--rebuild"], cwd=rita, env=dict(os.environ, ZEEK_LOGS=logs), capture_output=True, check=True)


def summary(scores: dict, pos: set) -> dict:
    order = sorted(scores)
    sp = [scores[h] for h in order if h in pos]
    sn = [scores[h] for h in order if h not in pos]
    return {"positives": len(sp), "negatives": len(sn),
            "recall_at_le_1_false_host": recall_at_fpr(sp, sn, 1 / len(sn)),
            "metrics": score_metrics(sp, sn, BOOT, SEED),
            "ranked": [[h, scores[h], h in pos] for h in sorted(order, key=lambda h: -scores[h])]}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--run", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--cache", default="~/Projects/Spectra_bench_data/.beacon-v2-cache")
    ap.add_argument("--zeek-dir", default="~/Projects/Spectra_bench_data/zeek/setc-out")
    ap.add_argument("--rita-root", default="~/Projects/Spectra_bench_data/tools/rita")
    ap.add_argument("--skip-rita", action="store_true")
    ap.add_argument("--dry-run-ok", action="store_true", help="skip the completeness refusal (plumbing tests on a short run only)")
    a = ap.parse_args()
    run = os.path.expanduser(a.run)
    if os.path.exists(os.path.join(run, "VOID.txt")):
        raise SystemExit(f"{run} contains VOID.txt: this run is void and must not be scored")
    mpath = os.path.join(run, "manifest.json")
    man = json.load(open(mpath))
    if man.get("set") != "C":
        raise SystemExit("not a set C manifest")
    comp = setb.check_run(run, man)
    bad = [k for k, v in comp["checks"].items() if not v]
    if bad and not a.dry_run_ok:
        raise SystemExit(f"run is not complete and sound: failed {bad}")
    cache = os.path.expanduser(a.cache)
    os.makedirs(cache, exist_ok=True)
    names = [f"host-{h['host']:02d}" for h in man["hosts"]]
    pos = {h["ip"] for h in man["hosts"] if h["positive"]}
    hashes, recs, beacon = {"manifest.json": setb.sha(mpath)}, [], {}
    for name in names:
        digest, r = cicv2.read_meta(os.path.join(run, name + ".pcap"), cache)
        hashes[name + ".pcap"] = digest
        recs += r
        for p in setb.spectra_pairs(r)[0]:
            beacon[tuple(p["pair"])] = p["score"]
    w = fuse(recs, beacon, INTERNAL)
    if w is None:
        raise SystemExit("E22 gives no verdict (N < 10)")
    hosts = sorted(w["hosts"])
    missing = sorted({h["ip"] for h in man["hosts"]} - set(hosts))
    universe = sorted(set(hosts) | {h["ip"] for h in man["hosts"]})     # a host without external flows scores 0
    fused = {h: w["hosts"].get(h, {}).get("score", 0.0) for h in universe}
    e21 = {h: max([s for (hh, _), s in beacon.items() if hh == h], default=0.0) for h in universe}
    rw = score_window(recs, INTERNAL, top=10 ** 9)
    e22s = {h: rw["hosts"].get(h, {}).get("score", 0.0) for h in universe}
    b1 = e22.b1_scores({h: v["top"] for h, v in rw["hosts"].items()})
    b1 = {h: b1.get(h, 0.0) for h in universe}
    out = {"set": "C (SIMULATED)", "prereg": "ci/prereg/e4.json", "run_id": man.get("run_id"), "git_commit": cic.git("rev-parse", "HEAD"),
           "completeness": {k: comp[k] for k in ("checks", "client_ok_total", "client_errors_total")}, "N": w["N"],
           "hosts_without_external_flows": missing,
           "fused": summary(fused, pos), "e21_alone": summary(e21, pos), "e22_alone": summary(e22s, pos), "b1": summary(b1, pos),
           "fused_alerts": {"true": sorted(h for h in universe if w["hosts"].get(h, {}).get("alert") and h in pos),
                            "false": sorted(h for h in universe if w["hosts"].get(h, {}).get("alert") and h not in pos)},
           "labels": man["labels"], "evidence": {h: w["hosts"][h]["top"] for h in hosts}}
    if not a.skip_rita:
        rita = os.path.expanduser(a.rita_root)
        logs = zeek_logs(run, names, os.path.join(os.path.expanduser(a.zeek_dir), man["run_id"]))
        db = "e4_" + "".join(c for c in man["run_id"].lower() if c.isalnum())
        rita_import(rita, logs, db)
        out["b2_rita"] = summary(e22.b2_scores(rita, db, universe), pos)
        out["rita_db"] = db
    rec = {k: (out[k]["recall_at_le_1_false_host"] or {}).get("recall") for k in ("fused", "e21_alone", "e22_alone", "b2_rita") if k in out}
    others = [rec[k] for k in ("e21_alone", "e22_alone", "b2_rita") if k in rec]
    out["gate"] = {"recall_at_le_1_false_host": rec,
                   "pass": None if "b2_rita" not in rec or a.dry_run_ok else bool(rec["fused"] >= 0.8 and all(rec["fused"] > o for o in others)),
                   "note": "step gate E4.0 on SIMULATED data; not the E4 engine gate of docs/35"}
    out["capture_sha256"] = hashes
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    json.dump(out, open(a.out, "w"), indent=1)
    print(json.dumps({"gate": out["gate"], "fused_alerts": out["fused_alerts"], "N": out["N"]}, indent=1), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
