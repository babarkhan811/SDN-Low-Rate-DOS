#!/usr/bin/env python3
"""Generate all figures for the IEEE paper from the real sweep / real-testbed CSVs.
No fabricated numbers: every value plotted is read directly from the CSVs produced
by run_sweeps.py (simulator) or the real-testbed battery (runs/battery)."""
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker as mticker
import numpy as np
import os

SW = os.path.join(os.path.dirname(__file__), "..", "browser", "sweep_results")
BAT = os.path.join(os.path.dirname(__file__), "..", "runs", "battery")
OUT = os.path.join(os.path.dirname(__file__), "figs")
os.makedirs(OUT, exist_ok=True)

plt.rcParams.update({
    "font.size": 9,
    "font.family": "serif",
    "axes.grid": True,
    "grid.alpha": 0.3,
    "figure.dpi": 200,
    "savefig.bbox": "tight",
})

COLORS = {"B0": "#999999", "B1": "#7f7f7f", "B2": "#8c564b", "B3": "#d62728", "P0": "#bcbd22",
          "P1": "#ff7f0e", "P2": "#1f77b4", "P3": "#2ca02c"}
MARK = {"B0": "x", "B1": "+", "B2": "v", "B3": "s", "P0": "d", "P1": "^", "P2": "o", "P3": "*"}

# ---------------------------------------------------------------- Figure 1
# E0: B0/B1/B2/B3 detection rate and latency inflation vs attack rate
df = pd.read_csv(f"{SW}/sweepA_rate_vs_detector.csv")
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.0, 2.6))
for det in ["B0", "B1", "B2", "B3"]:
    sub = df[df.detector == det].sort_values("rate")
    ax1.plot(sub.rate, sub.detect_rate * 100, marker=MARK[det], color=COLORS[det], label=det, linewidth=1.3)
    ax2.plot(sub.rate, sub.p95_inflation_pct_mean, marker=MARK[det], color=COLORS[det], label=det, linewidth=1.3)
ax1.set_xscale("log"); ax1.set_xlabel("Attack rate (pps)"); ax1.set_ylabel("Detection rate (\\%)")
ax1.set_ylim(-5, 105); ax1.set_title("(a) Detection rate")
ax2.set_xscale("log"); ax2.set_yscale("symlog"); ax2.set_xlabel("Attack rate (pps)")
ax2.set_ylabel("Benign $p_{95}$ latency inflation (\\%)"); ax2.set_title("(b) Latency inflation")
ax1.legend(fontsize=7, loc="center right")
fig.tight_layout()
fig.savefig(f"{OUT}/fig_e0_baseline.pdf")
plt.close(fig)

# ---------------------------------------------------------------- Figure 2
# E1: detection rate vs tier for B3,P0,P1,P2
df = pd.read_csv(f"{SW}/sweepB_tier_vs_detector.csv")
tiers = ["T0", "T1", "T2", "T3"]
dets = ["B3", "P0", "P1", "P2"]
x = np.arange(len(tiers))
w = 0.2
fig, ax = plt.subplots(figsize=(3.6, 2.6))
for i, det in enumerate(dets):
    sub = df[df.detector == det].set_index("tier").reindex(tiers)
    ax.bar(x + (i - 1.5) * w, sub.detect_rate * 100, width=w, color=COLORS[det], label=det)
ax.set_xticks(x); ax.set_xticklabels(tiers)
ax.set_ylabel("Detection rate (\\%)"); ax.set_xlabel("Attacker tier")
ax.set_ylim(0, 115)
ax.legend(fontsize=7, ncol=2, loc="upper center")
fig.tight_layout()
fig.savefig(f"{OUT}/fig_e1_tiers.pdf")
plt.close(fig)

# ---------------------------------------------------------------- Figure 3
# E2: false positives vs churn
df = pd.read_csv(f"{SW}/sweepC_churn_fp.csv")
fig, ax = plt.subplots(figsize=(3.6, 2.6))
for det in ["B3", "P0", "P1", "P2"]:
    sub = df[df.detector == det].sort_values("churn_per_hour")
    ax.plot(sub.churn_per_hour, sub.fp_per_src_hour_mean, marker=MARK[det], color=COLORS[det], label=det, linewidth=1.3)
ax.set_xlabel("Churn (port events / hour)")
ax.set_ylabel("False alerts / source-hour")
ax.legend(fontsize=7)
fig.tight_layout()
fig.savefig(f"{OUT}/fig_e2_churn_fp.pdf")
plt.close(fig)

# ---------------------------------------------------------------- Figure 4
# E3: k-source evasion, const pattern only, B3 vs P2
df = pd.read_csv(f"{SW}/sweepD_pattern_k_evasion.csv")
fig, ax = plt.subplots(figsize=(3.6, 2.6))
sub_const = df[df.pattern == "const"]
x = sorted(sub_const.k.unique())
width = 0.3
xi = np.arange(len(x))
for i, det in enumerate(["B3", "P2"]):
    sub = sub_const[sub_const.detector == det].set_index("k").reindex(x)
    ax.bar(xi + (i - 0.5) * width, sub.detect_rate * 100, width=width, color=COLORS[det], label=det)
ax.set_xticks(xi); ax.set_xticklabels([str(k) for k in x])
ax.set_xlabel("Number of distributed sources $k$ (const. pattern, T0)")
ax.set_ylabel("Detection rate (\\%)")
ax.set_ylim(0, 115)
ax.legend(fontsize=7)
fig.tight_layout()
fig.savefig(f"{OUT}/fig_e3_k_evasion.pdf")
plt.close(fig)

# ---------------------------------------------------------------- Figure 5 (headline)
# E7: detection rate vs ramp duration, B3/P2/P3
df = pd.read_csv(f"{SW}/sweepE_mimicry_ramp_vs_detector.csv")
fig, ax = plt.subplots(figsize=(3.6, 2.7))
for det in ["B3", "P2", "P3"]:
    sub = df[df.detector == det].sort_values("ramp_s")
    ax.plot(sub.ramp_s, sub.detect_rate * 100, marker=MARK[det], color=COLORS[det], label=det, linewidth=1.6, markersize=6)
ax.axvspan(60, 90, color="gray", alpha=0.15, lw=0)
ax.text(72, 50, "transition\n(60--90 s)", fontsize=6.5, ha="center", color="dimgray")
ax.set_xlabel("Ramp duration $\\mathrm{ramp\\_s}$ (s)")
ax.set_ylabel("T4 detection rate (\\%)")
ax.set_ylim(-5, 110)
ax.legend(fontsize=8, loc="center right")
fig.tight_layout()
fig.savefig(f"{OUT}/fig_e7_ramp_transition.pdf")
plt.close(fig)

# ---------------------------------------------------------------- Figure 6
# E8: FP cost P2 vs P3 under churn (overlapping lines -> show as grouped bars so identity is visible)
df = pd.read_csv(f"{SW}/sweepF_checkD_false_positive_cost.csv")
fig, ax = plt.subplots(figsize=(3.6, 2.6))
x = sorted(df.churn_per_hour.unique())
xi = np.arange(len(x))
width = 0.35
for i, det in enumerate(["P2", "P3"]):
    sub = df[df.detector == det].set_index("churn_per_hour").reindex(x)
    ax.bar(xi + (i - 0.5) * width, sub.fp_per_src_hour_mean, width=width, color=COLORS[det], label=det)
ax.set_xticks(xi); ax.set_xticklabels([str(c) for c in x])
ax.set_xlabel("Churn (port events / hour)")
ax.set_ylabel("False alerts / source-hour")
ax.legend(fontsize=7)
fig.tight_layout()
fig.savefig(f"{OUT}/fig_e8_checkd_fp_cost.pdf")
plt.close(fig)

# ---------------------------------------------------------------- Figure 7
# Real testbed battery (v2, 5 seeds/cell): detect_frac / fp_mean grouped
df = pd.read_csv(os.path.join(os.path.dirname(__file__), "battery2_agg.csv"))
tier_order = ["B3_T0", "B3_T4fast", "B3_T4slow", "P2_T0", "P2_T4fast", "P2_T4slow", "P3_T0", "P3_T4fast", "P3_T4slow"]
df = df.set_index("cell").reindex(tier_order).reset_index()
cond_order = ["T0", "T4fast", "T4slow"]
det_order = ["B3", "P2", "P3"]
fig, axes = plt.subplots(1, 2, figsize=(7.0, 2.8))
xi = np.arange(len(cond_order))
width = 0.25
ax = axes[0]
for i, det in enumerate(det_order):
    vals = [df[df.cell == f"{det}_{c}"].detect_frac.iloc[0] * 100 for c in cond_order]
    ax.bar(xi + (i - 1) * width, vals, width=width, color=COLORS[det], label=det)
ax.set_xticks(xi); ax.set_xticklabels(["T0", "T4 fast", "T4 slow"])
ax.set_ylabel("Attacker detected (\\%, 5 seeds)"); ax.set_ylim(0, 115)
ax.set_title("(a) Detection")
ax.legend(fontsize=7)

ax2 = axes[1]
for i, det in enumerate(det_order):
    vals = [df[df.cell == f"{det}_{c}"].fp_mean.iloc[0] for c in cond_order]
    ax2.bar(xi + (i - 1) * width, vals, width=width, color=COLORS[det], label=det)
ax2.set_xticks(xi); ax2.set_xticklabels(["T0", "T4 fast", "T4 slow"])
ax2.set_ylabel("Mean false-positive ports flagged")
ax2.set_title("(b) False positives")
fig.tight_layout()
fig.savefig(f"{OUT}/fig_realtestbed_battery.pdf")
plt.close(fig)

# ---------------------------------------------------------------- Figure 8 (new)
# E13: detection rate vs ramp duration at rate=8pps (below B3's threshold), B3/P2/P3
df = pd.read_csv(f"{SW}/sweepK_e13_below_b3_threshold.csv")
fig, ax = plt.subplots(figsize=(3.6, 2.7))
for det in ["B3", "P2", "P3"]:
    sub = df[df.detector == det].sort_values("ramp_s")
    ax.plot(sub.ramp_s, sub.detect_rate * 100, marker=MARK[det], color=COLORS[det], label=det, linewidth=1.6, markersize=6)
ax.axvspan(0, 30, color="gray", alpha=0.15, lw=0)
ax.text(45, 50, "P3 only wins\nat ramp=0", fontsize=6.5, ha="center", color="dimgray")
ax.set_xlabel("Ramp duration $\\mathrm{ramp\\_s}$ (s)")
ax.set_ylabel("T4 detection rate (\\%), rate=8\\,pps")
ax.set_ylim(-5, 110)
ax.legend(fontsize=8, loc="center right")
fig.tight_layout()
fig.savefig(f"{OUT}/fig_e13_below_b3_threshold.pdf")
plt.close(fig)

print("wrote figures:", os.listdir(OUT))

# ---------------------------------------------------------------- Figure 8
# E9: Check D hyperparameter-grid sensitivity. For each (d_mult, d_floor,
# d_alpha) combo, find the "crossover ramp" (largest ramp_s with detect_rate
# >= 0.5) and plot its distribution, plus the FP rate for the same grid.
dfG = pd.read_csv(f"{SW}/sweepG_checkD_hyperparam_grid.csv")
det_rows = dfG[dfG.metric == "detect_rate"].copy()
fp_rows = dfG[dfG.metric == "fp_per_src_hour"].copy()
crossovers = []
for (dm, df_, da), g in det_rows.groupby(["d_mult", "d_floor", "d_alpha"]):
    g = g.sort_values("ramp_s")
    above = g[g.value >= 0.5]
    crossover = above.ramp_s.max() if len(above) else 0
    fp = fp_rows[(fp_rows.d_mult == dm) & (fp_rows.d_floor == df_) & (fp_rows.d_alpha == da)]
    fp_val = fp.value.iloc[0] if len(fp) else float("nan")
    crossovers.append({"d_mult": dm, "d_floor": df_, "d_alpha": da,
                        "crossover_ramp_s": crossover, "fp_per_src_hour": fp_val})
dfX = pd.DataFrame(crossovers)
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.0, 2.8))
ax1.hist(dfX.crossover_ramp_s, bins=[0, 30, 60, 90, 120, 150, 180, 210],
         color="#2ca02c", edgecolor="black", alpha=0.85)
ax1.set_xlabel("Crossover ramp duration (s)\n(largest ramp with $\\geq$50\\% detection)")
ax1.set_ylabel("\\# hyperparameter combinations (of 27)")
ax1.set_title("(a) Transition point across grid")
ax2.scatter(dfX.fp_per_src_hour, dfX.crossover_ramp_s, c=dfX.d_mult, cmap="viridis", s=40)
sc = ax2.scatter(dfX.fp_per_src_hour, dfX.crossover_ramp_s, c=dfX.d_mult, cmap="viridis", s=40)
cbar = fig.colorbar(sc, ax=ax2); cbar.set_label("$d_{mult}$")
ax2.set_xlabel("False alerts / source-hour (no attack)")
ax2.set_ylabel("Crossover ramp duration (s)")
ax2.set_title("(b) Detection/FP tradeoff")
fig.tight_layout()
fig.savefig(f"{OUT}/fig_e9_hyperparam_grid.pdf")
plt.close(fig)

# ---------------------------------------------------------------- Figure 9
# E10: ML baseline (Isolation Forest) vs Check D, detection rate by ramp, and
# false-positive rate under legitimate benign bursts
dfH = pd.read_csv(f"{SW}/sweepH_ml_baseline_comparison.csv")
dfH2 = pd.read_csv(f"{SW}/sweepH2_ml_baseline_fp.csv")
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.0, 2.8))
ML_COLORS = {"P3_CheckD": "#2ca02c", "IsolationForest": "#9467bd"}
ML_LABELS = {"P3_CheckD": "Check D (P3)", "IsolationForest": "Isolation Forest"}
for det in ["P3_CheckD", "IsolationForest"]:
    sub = dfH[dfH.detector == det].sort_values("ramp_s")
    ax1.plot(sub.ramp_s, sub.detect_rate * 100, marker="o", color=ML_COLORS[det],
              label=ML_LABELS[det], linewidth=1.5)
ax1.set_xlabel("Ramp duration (s)"); ax1.set_ylabel("Detection rate (\\%)")
ax1.set_ylim(-5, 105); ax1.set_title("(a) Mimicry detection")
ax1.legend(fontsize=7)
x = sorted(dfH2.burst_rate_per_hour.unique())
xi = np.arange(len(x)); width = 0.35
for i, det in enumerate(["CheckD", "IsolationForest"]):
    key = "P3_CheckD" if det == "CheckD" else "IsolationForest"
    sub = dfH2[dfH2.detector == det].set_index("burst_rate_per_hour").reindex(x)
    ax2.bar(xi + (i - 0.5) * width, sub.frac_hosts_falsely_flagged * 100, width=width,
            color=ML_COLORS[key], label=ML_LABELS[key])
ax2.set_xticks(xi); ax2.set_xticklabels([str(v) for v in x])
ax2.set_xlabel("Legitimate bursts / host / hour")
ax2.set_ylabel("\\% benign hosts falsely flagged")
ax2.set_title("(b) False positives under legit bursts")
ax2.legend(fontsize=7)
fig.tight_layout()
fig.savefig(f"{OUT}/fig_e10_ml_baseline.pdf")
plt.close(fig)

# ---------------------------------------------------------------- Figure 10
# E11: harder ramp variants -- non-linear shapes and coordinated multi-host ramp
dfI = pd.read_csv(f"{SW}/sweepI_hard_ramp_variants.csv")
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.0, 2.8))
SHAPE_COLORS = {"shape=linear": "#2ca02c", "shape=logistic": "#1f77b4", "shape=stepwise": "#d62728"}
for variant, color in SHAPE_COLORS.items():
    sub = dfI[dfI.variant == variant].sort_values("ramp_s")
    label = variant.split("=")[1]
    ax1.plot(sub.ramp_s, sub.detect_rate * 100, marker="o", color=color, label=label, linewidth=1.5)
ax1.set_xlabel("Ramp duration (s)"); ax1.set_ylabel("Detection rate (\\%)")
ax1.set_ylim(-5, 105); ax1.set_title("(a) Ramp shape")
ax1.legend(fontsize=7, title="shape")
K_COLORS = {1: "#2ca02c", 4: "#ff7f0e", 10: "#9467bd"}
for k, color in K_COLORS.items():
    sub = dfI[dfI.variant == f"coordinated_k={k}"].sort_values("ramp_s")
    ax2.plot(sub.ramp_s, sub.detect_rate * 100, marker="s", color=color, label=f"$k$={k}", linewidth=1.5)
ax2.set_xlabel("Aggregate ramp duration (s)")
ax2.set_ylabel("Detection rate (\\%)"); ax2.set_ylim(-5, 105)
ax2.set_title("(b) Coordinated multi-host ramp")
ax2.legend(fontsize=7)
fig.tight_layout()
fig.savefig(f"{OUT}/fig_e11_hard_variants.pdf")
plt.close(fig)

print("wrote v2 figures")
