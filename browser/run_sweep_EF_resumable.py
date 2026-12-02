"""Checkpoint-resumable version of sweep_E (E7) and sweep_F (E8).

The sandbox environment has been idled/restarted mid-run twice already,
losing a long-running sweep_E each time (3 detectors x 11 ramps x 10 seeds,
at ~30x the per-cell cost of the old aggregate model). This script writes
each (detector, ramp_s) cell's row to the CSV immediately after computing it
and, on startup, skips any cell already present in an existing partial CSV
-- so a third interruption only costs the cells not yet written, not the
whole sweep.
"""
import csv
import os
import statistics as st
from sim_core import Cfg, run_cell

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sweep_results")
os.makedirs(OUT, exist_ok=True)

SEEDS_E = list(range(1, 11))
SEEDS_F = list(range(1, 11))


def agg(rows, keys):
    out = {}
    for k in keys:
        vals = [r[k] for r in rows if r[k] is not None]
        out[k + "_mean"] = st.mean(vals) if vals else None
        out[k + "_sd"] = st.pstdev(vals) if len(vals) > 1 else 0.0
    out["n"] = len(rows)
    out["detect_rate"] = sum(1 for r in rows if r["detected"]) / len(rows)
    return out


def _load_done(path, key_fields):
    """Return set of key tuples already present in an existing CSV, and the
    fieldnames to keep using (so the header stays stable across resumes)."""
    if not os.path.exists(path):
        return set(), None
    done = set()
    fieldnames = None
    with open(path, newline="") as f:
        r = csv.DictReader(f)
        fieldnames = r.fieldnames
        for row in r:
            done.add(tuple(row[k] for k in key_fields))
    return done, fieldnames


def sweep_E_resumable():
    path = f"{OUT}/sweepE_mimicry_ramp_vs_detector.csv"
    attack_s = 1800
    ramps = [0, 30, 60, 90, 120, 150, 180, 240, 300, 450, 600]
    key_fields = ["detector", "ramp_s"]
    done, fieldnames = _load_done(path, key_fields)
    print(f"[sweepE] resuming: {len(done)} cells already done", flush=True)

    first_write = not os.path.exists(path) or os.path.getsize(path) == 0
    f = open(path, "a", newline="")
    writer = None
    if fieldnames is not None:
        writer = csv.DictWriter(f, fieldnames=fieldnames)

    n_done_now = 0
    for det in ["B3", "P2", "P3"]:
        for ramp_s in ramps:
            key = (det, str(ramp_s))
            if key in done:
                continue
            cell = []
            for seed in SEEDS_E:
                c = Cfg(detector=det, tier="T4", pattern="const", rate=40, k=1,
                        n=50, attack_s=attack_s, ramp_s=ramp_s)
                cell.append(run_cell(c, seed * 5000 + ramp_s))
            a = agg(cell, ["ttd", "p95_inflation_pct", "peak_cpu_pct"])
            row = {"detector": det, "ramp_s": ramp_s, "attack_s": attack_s, **a}
            if writer is None:
                writer = csv.DictWriter(f, fieldnames=list(row.keys()))
                writer.writeheader()
            writer.writerow(row)
            f.flush()
            os.fsync(f.fileno())
            n_done_now += 1
            print(f"[sweepE] done det={det} ramp_s={ramp_s} detect_rate={a['detect_rate']}", flush=True)
    f.close()
    print(f"[sweepE] complete, {n_done_now} new cells this run", flush=True)


def sweep_F_resumable():
    path = f"{OUT}/sweepF_checkD_false_positive_cost.csv"
    key_fields = ["detector", "churn_per_hour"]
    done, fieldnames = _load_done(path, key_fields)
    print(f"[sweepF] resuming: {len(done)} cells already done", flush=True)

    f = open(path, "a", newline="")
    writer = None
    if fieldnames is not None:
        writer = csv.DictWriter(f, fieldnames=fieldnames)

    n_done_now = 0
    for det in ["P2", "P3"]:
        for churn in [0, 4, 10, 25, 50]:
            key = (det, str(churn))
            if key in done:
                continue
            cell = []
            for seed in SEEDS_F:
                c = Cfg(detector=det, tier="none", rate=0, k=1, n=50, churn_per_hour=churn)
                cell.append(run_cell(c, seed * 6000 + churn))
            a = agg(cell, ["fp_per_src_hour"])
            a["mean_false_alerts"] = st.mean([r["false_alerts"] for r in cell])
            a["mean_d_flagged_windows"] = st.mean([r["d_flagged_windows"] for r in cell])
            row = {"detector": det, "churn_per_hour": churn, **a}
            if writer is None:
                writer = csv.DictWriter(f, fieldnames=list(row.keys()))
                writer.writeheader()
            writer.writerow(row)
            f.flush()
            os.fsync(f.fileno())
            n_done_now += 1
            print(f"[sweepF] done det={det} churn={churn} fp_per_src_hour_mean={a['fp_per_src_hour_mean']}", flush=True)
    f.close()
    print(f"[sweepF] complete, {n_done_now} new cells this run", flush=True)




def sweep_E13_below_b3_threshold():
    """E13 (new): E7 established that at rate=40pps/k=1, B3's naive static
    rate-band threshold [10,100) pps eventually catches the attack regardless
    of ramp duration (TTD scales with ramp_s), simply because the attacker's
    sustained per-source rate happens to sit inside B3's detection band. That
    makes E7 alone an unfair/incomplete test of Check D's unique contribution:
    it doesn't show whether Check D helps when the attacker deliberately stays
    BELOW a naive rate threshold, which is precisely the low-rate adversary this
    paper is about. E13 reruns the same ramp sweep at rate=8pps (below B3's
    lo=10 floor), isolating whether Check D's self-baseline is what catches a
    genuinely low-rate attacker that a naive static threshold would miss."""
    path = f"{OUT}/sweepK_e13_below_b3_threshold.csv"
    attack_s = 1800
    ramps = [0, 30, 60, 90, 120, 150, 180, 240, 300, 450, 600]
    key_fields = ["detector", "ramp_s"]
    done, fieldnames = _load_done(path, key_fields)
    print(f"[sweepE13] resuming: {len(done)} cells already done", flush=True)

    f = open(path, "a", newline="")
    writer = None
    if fieldnames is not None:
        writer = csv.DictWriter(f, fieldnames=fieldnames)

    n_done_now = 0
    for det in ["B3", "P2", "P3"]:
        for ramp_s in ramps:
            key = (det, str(ramp_s))
            if key in done:
                continue
            cell = []
            for seed in SEEDS_E:
                c = Cfg(detector=det, tier="T4", pattern="const", rate=8, k=1,
                        n=50, attack_s=attack_s, ramp_s=ramp_s)
                cell.append(run_cell(c, seed * 7000 + ramp_s))
            a = agg(cell, ["ttd", "p95_inflation_pct", "peak_cpu_pct"])
            row = {"detector": det, "ramp_s": ramp_s, "attack_s": attack_s, **a}
            if writer is None:
                writer = csv.DictWriter(f, fieldnames=list(row.keys()))
                writer.writeheader()
            writer.writerow(row)
            f.flush()
            os.fsync(f.fileno())
            n_done_now += 1
            print(f"[sweepE13] done det={det} ramp_s={ramp_s} detect_rate={a['detect_rate']}", flush=True)
    f.close()
    print(f"[sweepE13] complete, {n_done_now} new cells this run", flush=True)


if __name__ == "__main__":
    import sys
    which = sys.argv[1] if len(sys.argv) > 1 else "all"
    if which in ("all", "ef"):
        sweep_E_resumable()
        sweep_F_resumable()
    if which in ("all", "e13"):
        sweep_E13_below_b3_threshold()
    print("ALL DONE", flush=True)
