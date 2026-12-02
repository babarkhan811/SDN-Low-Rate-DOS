import os
#!/usr/bin/env python3
"""Pull every number the revised paper text needs directly from the CSVs,
so paper.tex is never hand-transcribed from eyeballed figures."""
import pandas as pd
import json

SW = os.path.join(os.path.dirname(__file__), "..", "browser", "sweep_results")
BAT2 = os.path.join(os.path.dirname(__file__), "..", "runs", "battery2")

out = {}

# E7 (v2): canonical single-host T4, crossover ramp for P3
e = pd.read_csv(f"{SW}/sweepE_mimicry_ramp_vs_detector.csv")
p3 = e[e.detector == "P3"].sort_values("ramp_s")
b3 = e[e.detector == "B3"]
p2 = e[e.detector == "P2"]
out["e7_b3_p2_max_detect"] = max(b3.detect_rate.max(), p2.detect_rate.max())
above = p3[p3.detect_rate >= 0.5]
below = p3[p3.detect_rate < 0.5]
out["e7_last_full_detect_ramp"] = above.ramp_s.max() if len(above) else None
out["e7_first_zero_ramp"] = below.ramp_s.min() if len(below) else None
out["e7_fast_ttd_mean"] = p3[p3.ramp_s <= (out["e7_last_full_detect_ramp"] or 0)].ttd_mean.mean()
# Full per-detector table (needed for the B3-eventually-catches-up finding):
# B3's naive rate-threshold detects at rate=40/k=1 regardless of ramp, but with
# TTD that scales with ramp_s (it only trips once the rate crosses its static
# band); P2 (no Check D) never detects; P3 detects near-instantly for fast
# ramps then loses the attack entirely once ramp_s >= e7_first_zero_ramp.
e7_table = []
for det, gg in e.groupby("detector"):
    gg = gg.sort_values("ramp_s")
    for _, row in gg.iterrows():
        e7_table.append({"detector": det, "ramp_s": row.ramp_s,
                          "detect_rate": row.detect_rate,
                          "ttd_mean": None if pd.isna(row.ttd_mean) else row.ttd_mean})
out["e7_table"] = e7_table
out["e7_b3_ttd_at_max_ramp"] = b3.sort_values("ramp_s").ttd_mean.iloc[-1]
out["e7_b3_max_ramp_tested"] = int(b3.ramp_s.max())
out["e7_b3_always_detects"] = bool((b3.detect_rate >= 0.999).all())
out["e7_p2_never_detects"] = bool((p2.detect_rate <= 0.001).all())

# E13 (new): same ramp sweep at rate=8pps (k=1), chosen to sit BELOW B3's naive
# rate-threshold band [10,100) pps the whole time -- isolates whether Check D's
# self-baseline is what catches a genuinely low-rate attacker that a naive
# static-rate detector structurally cannot see, regardless of ramp duration.
e13 = pd.read_csv(f"{SW}/sweepK_e13_below_b3_threshold.csv")
e13_table = []
for det, gg in e13.groupby("detector"):
    gg = gg.sort_values("ramp_s")
    for _, row in gg.iterrows():
        e13_table.append({"detector": det, "ramp_s": row.ramp_s,
                           "detect_rate": row.detect_rate,
                           "ttd_mean": None if pd.isna(row.ttd_mean) else row.ttd_mean})
out["e13_table"] = e13_table
e13_b3 = e13[e13.detector == "B3"]
e13_p2 = e13[e13.detector == "P2"]
e13_p3 = e13[e13.detector == "P3"].sort_values("ramp_s")
out["e13_b3_max_detect"] = e13_b3.detect_rate.max()
out["e13_p2_max_detect"] = e13_p2.detect_rate.max()
e13_above = e13_p3[e13_p3.detect_rate >= 0.5]
e13_below = e13_p3[e13_p3.detect_rate < 0.5]
out["e13_p3_last_full_detect_ramp"] = e13_above.ramp_s.max() if len(e13_above) else None
out["e13_p3_first_zero_ramp"] = e13_below.ramp_s.min() if len(e13_below) else None
out["e13_p3_fast_ttd_mean"] = e13_p3[e13_p3.ramp_s <= (out["e13_p3_last_full_detect_ramp"] or 0)].ttd_mean.mean()

# E9: hyperparameter grid crossover distribution
g = pd.read_csv(f"{SW}/sweepG_checkD_hyperparam_grid.csv")
det_rows = g[g.metric == "detect_rate"]
fp_rows = g[g.metric == "fp_per_src_hour"]
crossovers = []
for (dm, df_, da), gg in det_rows.groupby(["d_mult", "d_floor", "d_alpha"]):
    gg = gg.sort_values("ramp_s")
    ab = gg[gg.value >= 0.5]
    crossovers.append(ab.ramp_s.max() if len(ab) else 0)
out["e9_n_combos"] = len(crossovers)
out["e9_crossover_min"] = min(crossovers)
out["e9_crossover_max"] = max(crossovers)
out["e9_fp_min"] = fp_rows.value.min()
out["e9_fp_max"] = fp_rows.value.max()
default = det_rows[(det_rows.d_mult == 4.0) & (det_rows.d_floor == 2.0) & (det_rows.d_alpha == 0.15)].sort_values("ramp_s")
default_ab = default[default.value >= 0.5]
out["e9_default_crossover"] = default_ab.ramp_s.max() if len(default_ab) else 0
out["e9_n_combos_with_fp"] = int((fp_rows.value > 0).sum())
out["e9_n_fp_rows"] = len(fp_rows)

# E10: ML baseline comparison
h = pd.read_csv(f"{SW}/sweepH_ml_baseline_comparison.csv")
cd = h[h.detector == "P3_CheckD"].sort_values("ramp_s")
iso = h[h.detector == "IsolationForest"].sort_values("ramp_s")
out["e10_checkd_detect_at_ramps"] = dict(zip(cd.ramp_s, cd.detect_rate))
out["e10_iso_detect_at_ramps"] = dict(zip(iso.ramp_s, iso.detect_rate))
h2 = pd.read_csv(f"{SW}/sweepH2_ml_baseline_fp.csv")
out["e10_fp_table"] = h2.to_dict(orient="records")

# E11: ramp-shape and coordination variants
e11 = pd.read_csv(f"{SW}/sweepI_hard_ramp_variants.csv")
out["e11_table"] = e11.to_dict(orient="records")

def _crossover(df):
    ab = df[df.detect_rate >= 0.5].sort_values("ramp_s")
    be = df[df.detect_rate < 0.5].sort_values("ramp_s")
    return (ab.ramp_s.max() if len(ab) else None, be.ramp_s.min() if len(be) else None)

out["e11_crossovers"] = {}
for variant, gg in e11.groupby("variant"):
    out["e11_crossovers"][variant] = _crossover(gg)

# E12: legitimate-burst false-positive robustness (rule-based P2 vs P3)
j = pd.read_csv(f"{SW}/sweepJ_legit_burst_fp.csv")
out["e12_table"] = j.to_dict(orient="records")
out["e12_max_fp"] = j.fp_per_src_hour.max()

# E11: hard ramp variants
i = pd.read_csv(f"{SW}/sweepI_hard_ramp_variants.csv")
out["e11_table"] = i.to_dict(orient="records")

# Real-testbed battery v2 (multi-seed)
# Methodology (verified against the original single-seed real_testbed_results.csv,
# which this reproduces exactly for every original cell): an "alert" event in
# events.csv is a true positive if its (dpid,port) matches an 'attacker'-role host
# in topology.json, else a false positive. detected = tp_locs > 0. n_false_positives
# = number of distinct non-attacker (dpid,port) locations that ever alerted.
# ttd_s = first attacker-location alert timestamp minus t_attack_start, for detected runs.
import glob, os, csv as _csv

def _extract_cell_run(d):
    meta_path = os.path.join(d, "meta.json")
    events_path = os.path.join(d, "events.csv")
    topo_path = os.path.join(d, "topology.json")
    if not (os.path.exists(meta_path) and os.path.exists(events_path) and os.path.exists(topo_path)):
        return None
    meta = json.load(open(meta_path))
    cfg = meta["cfg"]
    # cfg["tier"] collapses to "T0"/"T4" only; the fast/slow split lives in ramp_s
    # (0s = fast/instant onset, >0s = slow ramp). Recover the battery2 cell label
    # (matching the *_s<seed>.json filename stem) from that, not from cfg["tier"].
    base = os.path.basename(d)[4:]  # strip "out_"
    cell = base.rsplit("_s", 1)[0]  # e.g. "P3_T4slow"
    topo = json.load(open(topo_path))
    atk_loc, ben_loc = set(), set()
    for h, info in topo.items():
        loc = (info["dpid"], info["port"])
        (atk_loc if info["role"] == "attacker" else ben_loc).add(loc)
    t0 = meta.get("t_attack_start")
    alerts = [r for r in _csv.DictReader(open(events_path)) if r.get("kind") == "alert"]
    tp_locs, fp_locs = set(), set()
    first_tp_ts = None
    for row in alerts:
        try:
            loc = (int(row["dpid"]), int(row["port"]))
            ts = float(row["ts"])
        except (ValueError, KeyError):
            continue
        if loc in atk_loc:
            tp_locs.add(loc)
            if t0 is not None and (first_tp_ts is None or ts < first_tp_ts):
                first_tp_ts = ts
        elif loc in ben_loc:
            fp_locs.add(loc)
    detected = len(tp_locs) > 0
    ttd = (first_tp_ts - t0) if (detected and t0 is not None) else None
    return {
        "cell": cell, "detector": cfg["detector"], "tier": cfg["tier"], "ramp_s": cfg.get("ramp_s"),
        "seed": cfg["seed"], "n_attackers": len(atk_loc), "detected": int(detected),
        "tp": len(tp_locs), "n_false_positives": len(fp_locs), "ttd_s": ttd,
    }

per_run = []
for d in sorted(glob.glob(f"{BAT2}/out_*")):
    r = _extract_cell_run(d)
    if r is not None:
        r["out_dir"] = d
        per_run.append(r)

battery2_df = pd.DataFrame(per_run)
battery2_df.to_csv(os.path.join(os.path.dirname(__file__), "battery2_per_run.csv"), index=False)

agg_rows = []
if len(battery2_df):
    for cell, gg in battery2_df.groupby("cell"):
        n = len(gg)
        ttd_detected = gg.loc[gg.detected == 1, "ttd_s"].dropna()
        agg_rows.append({
            "cell": cell, "detector": gg.detector.iloc[0], "tier": gg.tier.iloc[0],
            "ramp_s": gg.ramp_s.iloc[0], "n_seeds": n,
            "n_attackers": int(gg.n_attackers.iloc[0]),
            "detect_frac": gg.detected.mean(),
            "n_detected": int(gg.detected.sum()),
            "ttd_mean_s": ttd_detected.mean() if len(ttd_detected) else None,
            "ttd_std_s": ttd_detected.std() if len(ttd_detected) > 1 else 0.0,
            "fp_mean": gg.n_false_positives.mean(),
            "fp_max": int(gg.n_false_positives.max()),
        })
battery2_agg = pd.DataFrame(agg_rows).sort_values("cell") if agg_rows else pd.DataFrame()
battery2_agg.to_csv(os.path.join(os.path.dirname(__file__), "battery2_agg.csv"), index=False)

out["battery2_cells_found"] = len(per_run)
out["battery2_n_cells_complete"] = int((battery2_df.groupby("cell").size() >= 5).sum()) if len(battery2_df) else 0
out["battery2_agg"] = battery2_agg.to_dict(orient="records")
out["battery2_per_run"] = per_run

with open(os.path.join(os.path.dirname(__file__), "numbers.json"), "w") as f:
    json.dump(out, f, indent=2, default=str)
print(json.dumps(out, indent=2, default=str)[:3000])
