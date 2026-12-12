"""E3.1 data amendment preparation (ci/prereg/e31.json, labels). Reads NO packet bytes and computes NO features.

For each held-out mixed capture it outputs:
* sha256 and size of the pcap and of the published split flow files;
* the infected host: the README's "Infected host" if stated, else the internal address (10/8, 172.16/12, 192.168/16,
  not .1 or .2) that is SrcAddr of the most flows in the full .binetflow;
* the infection instant in pcap seconds. The Argus text files print times in the local time of the machine that ran
  them, so they are anchored to the pcap clock by the first packet: instant = t_first_packet + (min StartTime of the
  .after.infection file - min StartTime of the full .binetflow). Mixed-7 has no split files: its instant is the
  timestamp of packet 165,942 (README: "almost last normal packet ... 165941"). Mixed-1 also gets a disinfection
  instant from its .after.desinfection file.
Only pcap record headers are read (timestamps and lengths).
"""
from __future__ import annotations

import argparse
import datetime as dt
import glob
import hashlib
import ipaddress
import json
import os
import re
import struct
import sys
from collections import Counter

CAPTURES = {
    "CTU-Mixed-Capture-1": "2015-07-28_mixed",
    "CTU-Mixed-Capture-2": "2015-09-08_mixed",
    "CTU-Mixed-Capture-3": "2015-03-19_winnormal",
    "CTU-Mixed-Capture-4": "2015-03-19_capture-win",
    "CTU-Mixed-Capture-5": "2015-03-19_winnormal",
    "CTU-Mixed-Capture-7": "capture-WinFull-2",
}
MIXED7_FIRST_INFECTED_PACKET = 165_942  # 1-based


def sha256(p: str) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def pcap_packet_ts(path: str, n: int = 1) -> float:
    """Timestamp of the n-th (1-based) record of a classic pcap; headers only."""
    with open(path, "rb") as f:
        g = f.read(24)
        magic = g[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            e = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            e = ">"
        else:
            raise ValueError(f"{path}: not a classic pcap")
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        for i in range(1, n + 1):
            h = f.read(16)
            if len(h) < 16:
                raise ValueError(f"{path}: fewer than {n} records")
            sec, frac, incl, _ = struct.unpack(e + "IIII", h)
            if i == n:
                return sec + frac / (1e9 if nano else 1e6)
            f.seek(incl, 1)
    raise AssertionError


def parse_ts(s: str) -> dt.datetime:
    return dt.datetime.strptime(s.strip(), "%Y/%m/%d %H:%M:%S.%f")


def binetflow_rows(path: str):
    with open(path, errors="replace") as f:
        hdr = f.readline().strip().split(",")
        si, ai = hdr.index("StartTime"), hdr.index("SrcAddr")
        for line in f:
            t = line.rstrip("\n").split(",")
            if len(t) > ai and t[si]:
                yield t[si], t[ai]


def min_start(path: str) -> dt.datetime:
    return min(parse_ts(s) for s, _ in binetflow_rows(path))


def max_start(path: str) -> dt.datetime:
    return max(parse_ts(s) for s, _ in binetflow_rows(path))


def internal(a: str) -> bool:
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        return False
    return ip.version == 4 and ip.is_private and not a.endswith((".1", ".2", ".255")) and not ip.is_loopback


def readme_host(readme: str) -> str | None:
    if not os.path.isfile(readme):
        return None
    m = re.search(r"Infected host:\s*([0-9.]+)", open(readme, errors="replace").read())
    return m.group(1) if m else None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", default=os.path.expanduser("~/Projects/Spectra_bench_data/stratosphere_mixed"))
    ap.add_argument("--readmes", required=True, help="dir with README-<n>.md copies of the published READMEs")
    a = ap.parse_args()
    out: dict = {"capture_sha256": {}, "bytes": {}, "infected_host": {}, "host_rule": {}, "infection_instant_pcap_s": {},
                 "disinfection_instant_pcap_s": {}, "instant_source": {}, "checks": {}}
    for folder, stem in CAPTURES.items():
        d = os.path.join(a.root, folder)
        pcap = os.path.join(d, stem + ".pcap")
        full = os.path.join(d, stem + ".binetflow")
        for p in sorted(glob.glob(os.path.join(d, stem + ".*"))):
            rel = f"{folder}/{os.path.basename(p)}"
            out["capture_sha256"][rel] = sha256(p)
            out["bytes"][rel] = os.path.getsize(p)
        n = folder.rsplit("-", 1)[1]
        host = readme_host(os.path.join(a.readmes, f"README-{n}.md"))
        if host:
            out["host_rule"][folder] = "README 'Infected host'"
        else:
            c = Counter(src for _, src in binetflow_rows(full) if internal(src))
            host = c.most_common(1)[0][0]
            out["host_rule"][folder] = f"most frequent internal SrcAddr in {stem}.binetflow ({dict(c.most_common(3))})"
        out["infected_host"][folder] = host
        t0 = pcap_packet_ts(pcap, 1)
        if folder == "CTU-Mixed-Capture-7":
            inst = pcap_packet_ts(pcap, MIXED7_FIRST_INFECTED_PACKET)
            out["instant_source"][folder] = f"timestamp of packet {MIXED7_FIRST_INFECTED_PACKET} (README)"
        else:
            base = min_start(full)
            after = os.path.join(d, stem + ".binetflow.after.infection")
            inst = t0 + (min_start(after) - base).total_seconds()
            before = os.path.join(d, stem + ".binetflow.before.infection")
            out["checks"][folder] = {"before_last_start_minus_instant_s": round(t0 + (max_start(before) - base).total_seconds() - inst, 3),
                                     "binetflow_first_start": str(base), "pcap_first_packet_ts": t0}
            out["instant_source"][folder] = "t_first_packet + (min StartTime of .after.infection - min StartTime of .binetflow)"
            dis = os.path.join(d, stem + ".binetflow.after.desinfection")
            if os.path.isfile(dis):
                out["disinfection_instant_pcap_s"][folder] = t0 + (min_start(dis) - base).total_seconds()
        out["infection_instant_pcap_s"][folder] = inst
        print(f"{folder}: host {host}  instant {inst:.6f}  ({out['host_rule'][folder][:40]})", file=sys.stderr)
    json.dump(out, sys.stdout, indent=1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
