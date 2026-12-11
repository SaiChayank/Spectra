"""Set C (ci/prereg/e4.json): schedule + manifest generator for the E4.0 fusion test (stdlib only, no network).

24 client hosts, 10 h, one window. Every host: shared chat (B2), app polling (B3), update check (B4), telemetry (B5),
hourly sync (B6), exactly as set B, plus browsing sessions to a Zipf-popular pool of 40 sites (one site per session).
Seeded subsets (labels live only in the manifest; clients never see them):
  positives (10)        one beacon each to its OWN server, cell drawn from intervals x jitters <= 50 %
  personal_periodic (2) negatives that poll their OWN service every 600 s +-10 %: rare AND periodic (known failure case)
  rare_visitors (12)    any host; 4 browsing sessions at random times to its OWN site: rare, not periodic
CLI: `python3 setc.py compose > docker-compose.setc.yml` (committed, checked by a test).
"""
from __future__ import annotations

import json
import math
import random
import sys

import simsched as S

SEED, HOSTS, POS, DURATION_S = 1337, 24, 10, 36000
CELLS = [(i, j) for i in S.INTERVALS for j in (0, 25, 50)]
WEB = [f"w-{k}.lab.example" for k in range(40)]
CDN = 4                                     # web pool served from 4 addresses (site k -> k % 4)


def build_manifest(seed: int = SEED, duration_s: int = DURATION_S) -> dict:
    pos = sorted(random.Random(f"{seed}-setc-pos").sample(range(HOSTS), POS))
    neg = [h for h in range(HOSTS) if h not in pos]
    cells = random.Random(f"{seed}-setc-cells").sample(CELLS, POS)
    personal = sorted(random.Random(f"{seed}-setc-personal").sample(neg, 2))
    rare = sorted(random.Random(f"{seed}-setc-rare").sample(range(HOSTS), 12))
    srv = [{"name": f"srv-c2-{k}", "sni": [f"c2-{k}.lab.example"], "class": "beacon"} for k in range(POS)]
    srv += [{"name": f"srv-{c.lower()}", "sni": [s], "class": c} for c, s in S.BENIGN.items() if c != "B1"]
    srv += [{"name": f"srv-cdn-{k}", "sni": WEB[k::CDN], "class": "web"} for k in range(CDN)]
    srv += [{"name": "srv-rare", "sni": [f"r-{h}.lab.example" for h in rare], "class": "rare"},
            {"name": "srv-personal", "sni": [f"p-{h}.lab.example" for h in personal], "class": "personal"}]
    for k, s in enumerate(srv):
        s["ip"] = f"203.0.113.{10 + k}"
    ip = {n: s["ip"] for s in srv for n in s["sni"]}
    scale = min(1.0, duration_s / DURATION_S)
    hs = []
    for h in range(HOSTS):
        profs = []
        if h in pos:
            i, j = cells[pos.index(h)]
            sni = f"c2-{pos.index(h)}.lab.example"
            profs.append({"class": "beacon", "sni": sni, "ip": ip[sni], "interval": i, "jitter": j,
                          "seed": f"{seed}-setc-{h}-beacon"})
        rnd = random.Random(f"{seed}-setc-{h}-windows")
        a, b = sorted(rnd.uniform(0, duration_s - 4 * 7200 * scale) for _ in range(2))
        w = 7200 * scale
        profs.append({"class": "B2", "sni": S.BENIGN["B2"], "ip": ip[S.BENIGN["B2"]], "seed": f"{seed}-setc-{h}-B2", "scale": scale})
        profs.append({"class": "B3", "sni": S.BENIGN["B3"], "ip": ip[S.BENIGN["B3"]], "seed": f"{seed}-setc-{h}-B3",
                      "windows": [[a, a + w], [b + w, b + 2 * w]]})
        for c, interval, jit in (("B4", 300, 0.10), ("B5", 64, 0.0), ("B6", 3600, 300 / 3600)):
            profs.append({"class": c, "sni": S.BENIGN[c], "ip": ip[S.BENIGN[c]], "interval": interval,
                          "jitter_frac": jit, "seed": f"{seed}-setc-{h}-{c}"})
        profs.append({"class": "web", "sni": WEB, "ip": [ip[s] for s in WEB], "seed": f"{seed}-setc-{h}-web"})
        if h in rare:
            sni = f"r-{h}.lab.example"
            profs.append({"class": "rare", "sni": sni, "ip": ip[sni], "seed": f"{seed}-setc-{h}-rare"})
        if h in personal:
            sni = f"p-{h}.lab.example"
            profs.append({"class": "B6", "sni": sni, "ip": ip[sni], "interval": 600, "jitter_frac": 0.10,
                          "seed": f"{seed}-setc-{h}-personal", "role": "personal_periodic"})
        hs.append({"host": h, "ip": f"203.0.113.{129 + h}", "positive": h in pos, "profiles": profs})
    return {"set": "C", "events_module": "setc", "seed": seed, "duration_s": duration_s, "network": S.NET,
            "labels": {"positives": pos, "personal_periodic": personal, "rare_visitors": rare},
            "servers": srv, "hosts": hs}


def _session(rng, t, sni, ip, n_lo, n_hi):
    out = []
    for _ in range(rng.randint(n_lo, n_hi)):
        out.append((t, sni, ip, int(rng.uniform(200, 2000)), int(min(200000, 1000 * rng.paretovariate(1.2)))))
        t += rng.lognormvariate(math.log(2), 1.0)
    return out


def events(p: dict, duration: int) -> list[tuple]:
    """[(t_offset_s, sni, ip, req_bytes, resp_bytes)]; set B classes delegate to simsched.events."""
    rng = random.Random(p["seed"])
    if p["class"] == "web":
        wts = [1 / (k + 1) for k in range(len(p["sni"]))]
        ev, t = [], rng.expovariate(1 / 1200)
        while t < duration:
            k = rng.choices(range(len(p["sni"])), wts)[0]
            ev += _session(rng, t, p["sni"][k], p["ip"][k], 5, 40)
            t += rng.expovariate(1 / 1200)
    elif p["class"] == "rare":
        ev = [e for t in sorted(rng.uniform(0, duration) for _ in range(4)) for e in _session(rng, t, p["sni"], p["ip"], 5, 20)]
    else:
        return S.events(p, duration)
    return sorted(e for e in ev if e[0] < duration)


def compose(m: dict) -> str:
    c = S.compose(m).replace("name: spectra-setb\n", "name: spectra-setc\n").replace(
        "simsched.py compose > docker-compose.yml", "setc.py compose > docker-compose.setc.yml")
    for s in m["servers"]:   # a server answers any SNI; show the first in its environment
        c = c.replace(f"SNI: {s['sni']}", f"SNI: {s['sni'][0]}")
    return c


if __name__ == "__main__":
    m = build_manifest()
    print(compose(m) if sys.argv[1:] == ["compose"] else json.dumps(m, indent=1), end="")
