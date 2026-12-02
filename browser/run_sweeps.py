import csv
import statistics as st
from sim_core import Cfg, run_cell

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sweep_results")
import os
os.makedirs(OUT, exist_ok=True)

SEEDS_A = list(range(1, 9))     # 8 reps
SEEDS_B = list(range(1, 9))
SEEDS_C = list(range(1, 9))
SEEDS_D = list(range(1, 7))     # 6 reps
SEEDS_E = list(range(1, 11))    # 10 reps -- T4/P3 is the paper's central claim
SEEDS_F = list(range(1, 11))    # 10 reps


def agg(rows, keys):
    out = {}
    for k in keys:
        vals = [r[k] for r in rows if r[k] is not None]
        out[k + "_mean"] = st.mean(vals) if vals else None
        out[k + "_sd"] = st.pstdev(vals) if len(vals) > 1 else 0.0
    out["n"] = len(rows)
    out["detect_rate"] = sum(1 for r in rows if r["detected"]) / len(rows)
    return out


def sweep_A():
    rows = []
    rates = [5, 10, 20, 50, 100, 200, 500]
    for det in ["B0", "B1", "B2", "B3"]:
        for rate in rates:
            cell = []
            for seed in SEEDS_A:
                c = Cfg(detector=det, tier="T0", pattern="const", rate=rate, k=1, n=50, churn_per_hour=0)
                cell.append(run_cell(c, seed * 1000 + rate))
            a = agg(cell, ["ttd", "p95_inflation_pct", "peak_cpu_pct"])
            rows.append({"detector": det, "rate": rate, **a})
    with open(f"{OUT}/sweepA_rate_vs_detector.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    return rows


def sweep_B():
    rows = []
    for det in ["B0", "B3", "P0", "P1", "P2"]:
        for tier in ["T0", "T1", "T2", "T3"]:
            cell = []
            for seed in SEEDS_B:
                c = Cfg(detector=det, tier=tier, pattern="const", rate=100, k=1, n=50, churn_per_hour=0)
                cell.append(run_cell(c, seed * 2000 + hash((det, tier)) % 97))
            a = agg(cell, ["ttd", "p95_inflation_pct", "recall_proxy"])
            rows.append({"detector": det, "tier": tier, **a})
    with open(f"{OUT}/sweepB_tier_vs_detector.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    return rows


def sweep_C():
    rows = []
    for det in ["B3", "P0", "P1", "P2"]:
        for churn in [0, 4, 10, 25, 50]:
            cell = []
            for seed in SEEDS_C:
                c = Cfg(detector=det, tier="none", rate=0, k=1, n=50, churn_per_hour=churn)
                cell.append(run_cell(c, seed * 3000 + churn))
            a = agg(cell, ["fp_per_src_hour"])
            a["mean_false_alerts"] = st.mean([r["false_alerts"] for r in cell])
            rows.append({"detector": det, "churn_per_hour": churn, **a})
    with open(f"{OUT}/sweepC_churn_fp.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    return rows


def sweep_D():
    rows = []
    for det in ["B3", "P2"]:
        for pattern in ["const", "burst", "periodic"]:
            for k in [1, 4, 16]:
                cell = []
                for seed in SEEDS_D:
                    c = Cfg(detector=det, tier="T0", pattern=pattern, rate=100, k=k, idle=10, n=50)
                    cell.append(run_cell(c, seed * 4000 + k * 7 + hash(pattern) % 11))
                a = agg(cell, ["ttd", "p95_inflation_pct"])
                rows.append({"detector": det, "pattern": pattern, "k": k, **a})
    with open(f"{OUT}/sweepD_pattern_k_evasion.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    return rows


def sweep_E():
    """E7: T4 mimicry vs. detector family, swept over ramp duration. A ramp_s of 0
    is an instant-onset mimic (same per-source rate/pattern as T0-T3, just with a
    valid identity binding); larger ramp_s is a patient adversary that raises its
    rate gradually inside a longer (attack_s) attack window, probing whether a
    slow enough ramp lets it poison Check D's own-rate EWMA baseline before the
    attack reaches its target rate."""
    rows = []
    attack_s = 1800  # 30 min patient window, long enough for the ramp sweep to matter
    ramps = [0, 30, 60, 90, 120, 150, 180, 240, 300, 450, 600]
    # Canonical T4 scenario is now a SINGLE compromised host (k=1), matching the
    # per-host Check D model (revision 2 of sim_core.py): with the self-baseline
    # genuinely per-host, splitting the same aggregate rate across many hosts
    # (k=10, as used in the original aggregate-model figure) pushes each
    # individual host's own rate close to Check D's d_floor, confounding the
    # ramp-duration effect with a load-distribution effect. The k-distribution
    # question is tested on its own terms in sweep_I (E11, coordinated variant).
    for det in ["B3", "P2", "P3"]:
        for ramp_s in ramps:
            cell = []
            for seed in SEEDS_E:
                c = Cfg(detector=det, tier="T4", pattern="const", rate=40, k=1,
                        n=50, attack_s=attack_s, ramp_s=ramp_s)
                cell.append(run_cell(c, seed * 5000 + ramp_s))
            a = agg(cell, ["ttd", "p95_inflation_pct", "peak_cpu_pct"])
            rows.append({"detector": det, "ramp_s": ramp_s, "attack_s": attack_s, **a})
    with open(f"{OUT}/sweepE_mimicry_ramp_vs_detector.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    return rows


def sweep_F():
    """E8: Check D's false-positive cost. Benign-only traffic (tier=none) under
    the same churn sweep as sweep_C, P2 vs. P3, to check whether adding Check D
    raises the false-alert budget beyond what identity+location+behavior (P2)
    already pays."""
    rows = []
    for det in ["P2", "P3"]:
        for churn in [0, 4, 10, 25, 50]:
            cell = []
            for seed in SEEDS_F:
                c = Cfg(detector=det, tier="none", rate=0, k=1, n=50, churn_per_hour=churn)
                cell.append(run_cell(c, seed * 6000 + churn))
            a = agg(cell, ["fp_per_src_hour"])
            a["mean_false_alerts"] = st.mean([r["false_alerts"] for r in cell])
            a["mean_d_flagged_windows"] = st.mean([r["d_flagged_windows"] for r in cell])
            rows.append({"detector": det, "churn_per_hour": churn, **a})
    with open(f"{OUT}/sweepF_checkD_false_positive_cost.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    return rows


if __name__ == "__main__":
    a = sweep_A()
    b = sweep_B()
    c = sweep_C()
    d = sweep_D()
    e = sweep_E()
    f = sweep_F()
    print("sweep A rows:", len(a))
    print("sweep B rows:", len(b))
    print("sweep C rows:", len(c))
    print("sweep D rows:", len(d))
    print("sweep E rows:", len(e))
    print("sweep F rows:", len(f))
