"""E4.0 evidence fusion: beacon (E21) x rarity (E22) on the same destination (ci/prereg/e4.json, frozen 2026-12-11).

  f(h,d)      sqrt(b(h,d) * r(h,d))    b = E21 v2a1 pair score (0 without verdict), r = E22 pair score (0 below 2 flows)
  host score  max over d of f(h,d); evidence = top 3 destinations with both components
  alert       some destination with b >= 0.8 AND r >= 0.5 (both components' frozen thresholds)

No new constants; nothing fitted.  Not wired into the product: retrospective scorer for the E4.0 gate.
"""

from __future__ import annotations

import math

from .beacon import DEFAULT_THRESHOLD as BEACON_THRESHOLD
from .rarity import THRESHOLD as RARITY_THRESHOLD
from .rarity import score_window

TOP = 3


def fuse(records, beacon: dict, internal_nets=None) -> dict | None:
    """Host scores for one window. ``beacon`` maps (host, dest) -> E21 score; dest uses the E21/E22 key
    (lower-cased SNI without trailing dot, else destination IP).  None when E22 gives no verdict (N < 10)."""
    kw = {} if internal_nets is None else {"internal_nets": internal_nets}
    w = score_window(records, top=10 ** 9, **kw)
    if w is None:
        return None
    out = {}
    for h, v in w["hosts"].items():
        ev = []
        for e in v["top"]:
            b = float(beacon.get((h, e["dest"]), 0.0))
            ev.append({"dest": e["dest"], "score": math.sqrt(b * e["score"]), "beacon": b, "rarity": e["score"],
                       "prevalence": e["prevalence"], "hours": e["hours"], "flows": e["flows"],
                       "alert": b >= BEACON_THRESHOLD and e["score"] >= RARITY_THRESHOLD})
        ev.sort(key=lambda e: (-e["score"], -e["flows"], e["dest"]))
        out[h] = {"score": ev[0]["score"] if ev else 0.0, "alert": any(e["alert"] for e in ev), "top": ev[:TOP]}
    return {"N": w["N"], "hosts": out}
