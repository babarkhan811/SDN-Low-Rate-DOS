"""New experiments (E9-E12) added for the revised, per-host simulator
(sim_core.py). Run with: python3 run_sweeps_v2.py
Uses multiprocessing since the per-host model is ~30x the per-call cost of the
old aggregate model and E9's grid needs hundreds of run_cell calls.
"""
import csv
import os
import statistics as st
from multiprocessing import Pool
from sim_core import Cfg, run_cell

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sweep_results")
os.makedirs(OUT, exist_ok=True)

N_HOSTS = 40
SEEDS9 = list(range(1, 11))   # 10 seeds for E9 grid (cost-bounded)
SEEDS10 = list(range(1, 21))  # 20 seeds for E10 (ML baseline needs more for AUC-ish stats)
SEEDS11 = list(range(1, 21))
SEEDS12 = list(range(1, 21))


def _run(args):
    cfg_kwargs, seed = args
    c = Cfg(**cfg_kwargs)
    r = run_cell(c, seed)
    return r


def sweep_e9():
    """Check D hyperparameter sweep: does the fast/slow detection transition
    hold across a grid of (d_mult, d_floor, d_alpha), or only at the one
    hand-picked parameterization used in the original pilot study?"""
    rows = []
    grid = []
    for d_mult in (2.0, 4.0, 6.0):
        for d_floor in (1.0, 2.0, 4.0):
            for d_alpha in (0.08, 0.15, 0.30):
                grid.append((d_mult, d_floor, d_alpha))
    ramps = [0, 30, 60, 90, 120, 180]
    with Pool(2) as pool:
        for (d_mult, d_floor, d_alpha) in grid:
            # detection rate vs ramp, single compromised host (k=1), canonical T4 config
            for ramp_s in ramps:
                kwargs = dict(detector="P3", tier="T4", rate=40.0, k=1, pattern="const",
                              attack_s=1800, ramp_s=ramp_s, n=N_HOSTS,
                              d_mult=d_mult, d_floor=d_floor, d_alpha=d_alpha)
                results = pool.map(_run, [(kwargs, sd) for sd in SEEDS9])
                det_rate = sum(r["detected"] for r in results) / len(results)
                ttds = [r["ttd"] for r in results if r["ttd"] is not None]
                rows.append({
                    "d_mult": d_mult, "d_floor": d_floor, "d_alpha": d_alpha,
                    "ramp_s": ramp_s, "metric": "detect_rate",
                    "value": det_rate, "mean_ttd": (st.mean(ttds) if ttds else ""),
                    "n_seeds": len(results),
                })
            # false-positive rate for this hyperparameter combo, no attack, no churn
            kwargs_fp = dict(detector="P3", tier="none", n=N_HOSTS, attack_s=600,
                              d_mult=d_mult, d_floor=d_floor, d_alpha=d_alpha)
            results_fp = pool.map(_run, [(kwargs_fp, sd) for sd in SEEDS9])
            fp_rate = st.mean(r["fp_per_src_hour"] for r in results_fp)
            rows.append({
                "d_mult": d_mult, "d_floor": d_floor, "d_alpha": d_alpha,
                "ramp_s": "", "metric": "fp_per_src_hour",
                "value": fp_rate, "mean_ttd": "", "n_seeds": len(results_fp),
            })
    with open(os.path.join(OUT, "sweepG_checkD_hyperparam_grid.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["d_mult", "d_floor", "d_alpha", "ramp_s",
                                          "metric", "value", "mean_ttd", "n_seeds"])
        w.writeheader()
        w.writerows(rows)
    print("E9 done:", len(rows), "rows")


def _iso_forest_detect(rate_series, n_warm_windows, contamination=0.05):
    """Per-host Isolation Forest baseline: trains ONLY on the host's true
    warm-up-phase rate samples (before any attack traffic exists), flags
    later windows whose rate is scored anomalous relative to that training
    distribution. A learned analogue of Check D's hand-written EWMA rule,
    used only to compare detection/FP rates, not re-implemented inside the
    controller. n_warm_windows must be the exact warm-up window count (not a
    fraction of the whole series) -- using a fraction of a long attack window
    would silently include attack-phase samples in training."""
    from sklearn.ensemble import IsolationForest
    import numpy as np
    x = np.array(rate_series).reshape(-1, 1)
    train = x[:n_warm_windows]
    if train.std() < 1e-6:
        train = train + np.random.RandomState(0).normal(0, 1e-3, train.shape)
    clf = IsolationForest(n_estimators=200, contamination=contamination, random_state=0)
    clf.fit(train)
    pred = clf.predict(x)  # -1 = anomaly, 1 = normal
    return pred


def sweep_e10():
    """ML baseline comparison: does a simple unsupervised per-host anomaly
    detector (Isolation Forest over each host's own rate time series) already
    catch T4 without Check D's bespoke rule, or does Check D add real value?
    Uses the single compromised-host canonical T4 config (rate=40, k=1)."""
    import numpy as np
    from sim_core import S, HostState, WINDOW_S, WARM, phase_at, eff_attack, attacker_total_rate, _ramp_factor
    rows = []
    ramps = [0, 30, 60, 90, 120, 180]
    for ramp_s in ramps:
        c = Cfg(detector="P3", tier="T4", rate=40.0, k=1, pattern="const",
                attack_s=1800, ramp_s=ramp_s, n=N_HOSTS)
        checkd_hits, isoforest_hits = 0, 0
        checkd_fps, isoforest_fps = [], []
        for seed in SEEDS10:
            r = run_cell(c, seed)
            checkd_hits += int(r["detected"])
            # Reconstruct the attacker host's own per-window rate series directly
            # (re-simulate just the attacker-host rate signal at the same seed/ramp
            # for the Isolation Forest input, since run_cell doesn't expose raw
            # per-window series by default).
            rate_series = []
            atk_dur = c.attack_s
            t = 0.0
            dt = 0.1
            win_acc, win_wr = 0.0, 0.0
            import random as _random
            rng = _random.Random(seed)
            while t < WARM + atk_dur:
                t += dt
                ph = phase_at(t, atk_dur)
                inst = 0.0
                if ph == "attack":
                    x = min(1.0, max(0.0, (t - WARM) / ramp_s)) if ramp_s > 0 else 1.0
                    inst = c.rate * x
                win_wr += inst * dt
                win_acc += dt
                if win_acc >= WINDOW_S:
                    rate_series.append(win_wr / WINDOW_S)
                    win_acc, win_wr = 0.0, 0.0
            # Isolation Forest needs a real calibration history to learn "normal"
            # from, unlike Check D's EWMA which starts from zero and adapts
            # online; giving it only the simulator's 20 s warm-up (8 windows)
            # would be an unrealistically weak baseline, not a fair comparison.
            # We prepend 120 windows (5 min) of this host's own pre-compromise
            # quiescent rate (small Gaussian jitter around 0) as training history,
            # matching how a real deployment would calibrate before relying on
            # a learned per-host model.
            n_calib = 120
            calib = [max(0.0, rng.gauss(0, 0.15)) for _ in range(n_calib)]
            full_series = calib + rate_series
            pred = _iso_forest_detect(full_series, n_calib)
            # "detected" if any post-calibration window is flagged anomalous
            isoforest_hits += int((pred[n_calib:] == -1).any())
        rows.append({"ramp_s": ramp_s, "detector": "P3_CheckD",
                      "detect_rate": checkd_hits / len(SEEDS10)})
        rows.append({"ramp_s": ramp_s, "detector": "IsolationForest",
                      "detect_rate": isoforest_hits / len(SEEDS10)})
    with open(os.path.join(OUT, "sweepH_ml_baseline_comparison.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["ramp_s", "detector", "detect_rate"])
        w.writeheader()
        w.writerows(rows)
    print("E10 done:", len(rows), "rows")
    sweep_e10_fp()


def sweep_e10_fp():
    """Companion to E10's detection-rate comparison: does the Isolation Forest
    baseline pay for its slow-ramp detection with a higher false-positive rate
    on ordinary benign hosts (including ones with legitimate rate bursts) than
    Check D? A learned baseline that only wins by also over-alerting on
    benign hosts is not a strict improvement."""
    import random as _random
    rows = []
    n_calib = 120
    for burst_rate_per_hour in (0.0, 1.0, 4.0):
        checkd_fp_hosts, isoforest_fp_hosts = 0, 0
        n_hosts_tested = 30
        for seed in range(1, n_hosts_tested + 1):
            rng = _random.Random(seed)
            lam = burst_rate_per_hour / 3600.0
            in_burst_until = -1.0
            t = 0.0
            series = []
            # 1200 s of benign-only observation per host, 2.5 s windows, after calibration
            win_acc, win_wr = 0.0, 0.0
            dur = 1200.0
            while t < dur:
                t += 0.1
                base = max(0.0, 0.22 + rng.gauss(0, 1) * 0.3)
                if lam > 0:
                    if t >= in_burst_until and rng.random() < lam * 0.1:
                        in_burst_until = t + 45.0
                    if t < in_burst_until:
                        base *= 6.0
                win_wr += base * 0.1
                win_acc += 0.1
                if win_acc >= 2.5:
                    series.append(win_wr / 2.5)
                    win_acc, win_wr = 0.0, 0.0
            # Check D (EWMA, same constants as the main detector)
            ewma, d_mult, d_floor, d_alpha = 0.0, 4.0, 2.0, 0.15
            d_flag_any = False
            for v in series:
                if v > ewma * d_mult + d_floor:
                    d_flag_any = True
                else:
                    ewma = (1 - d_alpha) * ewma + d_alpha * v
            checkd_fp_hosts += int(d_flag_any)
            # Isolation Forest calibration history: drawn from this SAME host's
            # own ordinary benign generative process (not near-zero quiescence --
            # that would be the wrong reference distribution for a host that is
            # always benignly active, and would trivially flag every real benign
            # sample as anomalous). No bursts injected during calibration itself,
            # matching a deployment that calibrates from a representative but
            # burst-free window before going live.
            calib = [max(0.0, rng.gauss(0, 1) * 0.3 + 0.22) for _ in range(n_calib)]
            pred = _iso_forest_detect(calib + series, n_calib)
            isoforest_fp_hosts += int((pred[n_calib:] == -1).any())
        rows.append({"burst_rate_per_hour": burst_rate_per_hour, "detector": "CheckD",
                      "frac_hosts_falsely_flagged": checkd_fp_hosts / n_hosts_tested})
        rows.append({"burst_rate_per_hour": burst_rate_per_hour, "detector": "IsolationForest",
                      "frac_hosts_falsely_flagged": isoforest_fp_hosts / n_hosts_tested})
    with open(os.path.join(OUT, "sweepH2_ml_baseline_fp.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["burst_rate_per_hour", "detector",
                                          "frac_hosts_falsely_flagged"])
        w.writeheader()
        w.writerows(rows)
    print("E10-FP done:", len(rows), "rows")


def sweep_e11():
    """Harder T4 variants: non-linear ramp shapes, and a coordinated multi-host
    ramp that splits the climb across k compromised hosts."""
    rows = []
    with Pool(2) as pool:
        for shape in ("linear", "logistic", "stepwise"):
            for ramp_s in (0, 30, 60, 90, 120, 180):
                kwargs = dict(detector="P3", tier="T4", rate=40.0, k=1, pattern="const",
                              attack_s=1800, ramp_s=ramp_s, ramp_shape=shape, n=N_HOSTS)
                results = pool.map(_run, [(kwargs, sd) for sd in SEEDS11])
                det_rate = sum(r["detected"] for r in results) / len(results)
                rows.append({"variant": f"shape={shape}", "ramp_s": ramp_s,
                              "k": 1, "detect_rate": det_rate, "n_seeds": len(results)})
        for k in (1, 4, 10):
            for ramp_s in (0, 30, 60, 90, 120, 180):
                kwargs = dict(detector="P3", tier="T4", rate=40.0, k=k, pattern="const",
                              attack_s=1800, ramp_s=ramp_s, ramp_shape="linear",
                              coordinated=True, n=N_HOSTS)
                results = pool.map(_run, [(kwargs, sd) for sd in SEEDS11])
                det_rate = sum(r["detected"] for r in results) / len(results)
                rows.append({"variant": f"coordinated_k={k}", "ramp_s": ramp_s,
                              "k": k, "detect_rate": det_rate, "n_seeds": len(results)})
    with open(os.path.join(OUT, "sweepI_hard_ramp_variants.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["variant", "ramp_s", "k", "detect_rate", "n_seeds"])
        w.writeheader()
        w.writerows(rows)
    print("E11 done:", len(rows), "rows")


def sweep_e12():
    """Legitimate-burst false-positive robustness: does Check D false-fire on
    benign hosts that have real, large legitimate rate swings (software update/
    backup-style bursts), not just idealized flat-noise benign traffic?"""
    rows = []
    with Pool(2) as pool:
        for burst_rate in (0.0, 0.5, 1.0, 2.0, 4.0):
            for detector in ("P2", "P3"):
                kwargs = dict(detector=detector, tier="none", n=N_HOSTS, attack_s=1200,
                              burst_rate_per_hour=burst_rate, burst_mult=6.0, burst_dur_s=45.0)
                results = pool.map(_run, [(kwargs, sd) for sd in SEEDS12])
                fp_rate = st.mean(r["fp_per_src_hour"] for r in results)
                rows.append({"burst_rate_per_hour": burst_rate, "detector": detector,
                              "fp_per_src_hour": fp_rate, "n_seeds": len(results)})
    with open(os.path.join(OUT, "sweepJ_legit_burst_fp.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["burst_rate_per_hour", "detector",
                                          "fp_per_src_hour", "n_seeds"])
        w.writeheader()
        w.writerows(rows)
    print("E12 done:", len(rows), "rows")


if __name__ == "__main__":
    import sys
    which = sys.argv[1] if len(sys.argv) > 1 else "all"
    if which in ("all", "e9"):
        sweep_e9()
    if which in ("all", "e10"):
        sweep_e10()
    if which in ("all", "e11"):
        sweep_e11()
    if which in ("all", "e12"):
        sweep_e12()
