"""Single driver to regenerate every simulator sweep under sim_core.py
revision 3 (ground-truth-leakage fix). Run with: python3 run_all_rev3.py
Prints progress markers so a background run can be monitored by tailing
stdout/log."""
import sys
import time

t_start = time.time()


def log(msg):
    print(f"[{time.time()-t_start:8.1f}s] {msg}", flush=True)


log("=== A/B/C/D (quick, non-resumable) ===")
import run_sweeps as rs
a = rs.sweep_A(); log(f"A done: {len(a)} rows")
b = rs.sweep_B(); log(f"B done: {len(b)} rows")
c = rs.sweep_C(); log(f"C done: {len(c)} rows")
d = rs.sweep_D(); log(f"D done: {len(d)} rows")

log("=== E/F/K (resumable) ===")
import run_sweep_EF_resumable as ef
ef.sweep_E_resumable(); log("E done")
ef.sweep_F_resumable(); log("F done")
ef.sweep_E13_below_b3_threshold(); log("K (E13) done")

log("=== G/H/I/J (run_sweeps_v2) ===")
import run_sweeps_v2 as v2
v2.sweep_e9(); log("G (E9) done")
v2.sweep_e10(); log("H/H2 (E10) done")
v2.sweep_e11(); log("I (E11) done")
v2.sweep_e12(); log("J (E12) done")

log("ALL SWEEPS COMPLETE")
