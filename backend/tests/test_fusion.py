from spectra.modules.corr.fusion import fuse
from spectra.modules.corr.rarity import score_window


def _f(src, dst, t, sni=None):
    return {"src": f"{src}:50000", "dst": f"{dst}:443", "start_ts": t, "duration": 0.0, "sni": sni}


def _net():
    return [_f(f"10.0.0.{i}", "8.8.8.8", h * 3600.0 + i, "Popular.example.") for i in range(1, 11) for h in range(3)]


def test_needs_both_on_the_same_destination():
    c2 = [_f("10.0.0.3", "6.6.6.6", h * 3600.0) for h in range(4)]          # rare + persistent
    rare_only = [_f("10.0.0.4", "7.7.7.7", h * 3600.0) for h in range(4)]   # rare, not periodic
    recs = _net() + c2 + rare_only
    beacon = {("10.0.0.3", "6.6.6.6"): 0.81, ("10.0.0.5", "popular.example"): 0.95,   # periodic but popular
              ("10.0.0.4", "8.8.8.8"): 0.9}                                           # beacon on another dest
    h = fuse(recs, beacon)["hosts"]
    assert h["10.0.0.3"]["alert"] and abs(h["10.0.0.3"]["score"] - 0.81 ** 0.5) < 1e-9
    assert h["10.0.0.3"]["top"][0]["dest"] == "6.6.6.6"
    assert not h["10.0.0.5"]["alert"] and abs(h["10.0.0.5"]["score"] - (0.95 * 0.1) ** 0.5) < 1e-9
    assert not h["10.0.0.4"]["alert"] and h["10.0.0.4"]["score"] == 0.0     # 7.7.7.7 has no beacon score
    assert not h["10.0.0.1"]["alert"] and h["10.0.0.1"]["score"] == 0.0     # no beacon evidence at all


def test_below_beacon_threshold_does_not_alert_and_no_verdict_passes_through():
    c2 = [_f("10.0.0.3", "6.6.6.6", h * 3600.0) for h in range(4)]
    assert not fuse(_net() + c2, {("10.0.0.3", "6.6.6.6"): 0.79})["hosts"]["10.0.0.3"]["alert"]
    assert fuse([_f("10.0.0.1", "1.2.3.4", 0.0)] * 3, {}) is None


def test_rarity_top_parameter_keeps_every_pair():
    recs = _net() + [_f("10.0.0.3", f"6.6.6.{k}", h * 3600.0) for k in range(5) for h in range(2)]
    assert len(score_window(recs)["hosts"]["10.0.0.3"]["top"]) == 3
    assert len(score_window(recs, top=100)["hosts"]["10.0.0.3"]["top"]) == 6
