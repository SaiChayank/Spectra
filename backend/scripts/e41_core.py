"""E4.1 per-host behaviour change detector (ci/prereg/e41.json, detector). Research code, not wired into the product.

Metadata only: per-flow records keep the destination address and port, the TLS server name, byte counts and
packet counts; no payload byte is read or stored.
"""
from __future__ import annotations

import numpy as np

FEATURES = ("flows", "dst_ips", "new_dst_ips", "new_sni", "dst_ports", "bytes_out", "dns_flows", "failed")
WARM_UP_S = 6 * 3600.0
MAD_K = 1.4826


def flow_records(flows, host: str) -> dict:
    """Flows STARTED by `host` (it is the initiator, Flow.src_ip) as compact metadata arrays, sorted by start time."""
    out = [f for f in flows if f.src_ip == host]
    out.sort(key=lambda f: float(f.start_ts))
    sni = []
    for f in out:
        t = getattr(f, "client_tls", None)
        sni.append((t.sni or "") if t is not None else "")
    return {
        "start": np.array([float(f.start_ts) for f in out], float),
        "dst": np.array([f.dst_ip for f in out], dtype="U64"),
        "dport": np.array([int(f.dst_port) for f in out], int),
        "sni": np.array(sni, dtype="U256"),
        "bytes_out": np.array([int(f.bytes_fwd) for f in out], np.int64),
        "dns": np.array([int(f.dst_port) == 53 and int(f.proto) in (6, 17) for f in out], bool),
        "failed": np.array([int(f.proto) == 6 and int(f.packets_bwd) == 0 for f in out], bool),
    }


def window_counts(rec: dict, width: float, t0: float, t_end: float) -> tuple[np.ndarray, np.ndarray]:
    """Per window [t0 + k*width, t0 + (k+1)*width) up to t_end: raw feature counts (n_windows x 8) and window starts.
    'new' means not seen in any earlier flow of the host since t0."""
    n = max(int(np.floor((t_end - t0) / width)) + 1, 1)
    starts = t0 + width * np.arange(n)
    c = np.zeros((n, len(FEATURES)))
    idx = np.floor((rec["start"] - t0) / width).astype(int)
    seen_dst: set = set()
    seen_sni: set = set()
    for w in range(n):
        sel = np.flatnonzero(idx == w)
        if len(sel) == 0:
            continue
        dsts = rec["dst"][sel]
        snis = [s for s in rec["sni"][sel] if s]
        new_d = set(dsts.tolist()) - seen_dst
        new_s = set(snis) - seen_sni
        c[w] = [len(sel), len(set(dsts.tolist())), len(new_d), len(new_s), len(set(rec["dport"][sel].tolist())),
                rec["bytes_out"][sel].sum(), rec["dns"][sel].sum(), rec["failed"][sel].sum()]
        seen_dst |= new_d
        seen_sni |= new_s
    return c, starts


def window_scores(counts: np.ndarray, starts: np.ndarray, width: float, t0: float, combiner: str) -> np.ndarray:
    """Robust z of each log1p feature against the host's own earlier windows; combined over positive z.
    Windows that END before t0 + 6 h are warm-up and get NaN."""
    x = np.log1p(counts)
    s = np.full(len(x), np.nan)
    for w in range(len(x)):
        if starts[w] + width < t0 + WARM_UP_S or w == 0:
            continue
        hist = x[:w]
        med = np.median(hist, axis=0)
        mad = np.median(np.abs(hist - med), axis=0)
        z = (x[w] - med) / (MAD_K * mad + 1.0)
        pz = np.clip(z, 0, None)
        s[w] = pz.max() if combiner == "max" else pz.sum()
    return s


def threshold_per_host_day(neg_scores: np.ndarray, neg_hours: float, max_per_day: float = 1.0) -> float:
    """Lowest score v with #(neg >= v) <= max_per_day * days (ties never split). +inf if no alert is allowed."""
    allowed = int(np.floor(max_per_day * neg_hours / 24.0))
    v = np.sort(neg_scores[np.isfinite(neg_scores)])[::-1]
    if len(v) == 0:
        return float("inf")
    if allowed >= len(v):
        return float(v[-1])
    return float(np.nextafter(v[allowed], np.inf))   # the (allowed+1)-th highest and its ties do NOT alert
