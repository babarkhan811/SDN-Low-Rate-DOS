# Mimicry-Resistant Detection of Low-Rate Control-Plane DoS in SDN

Research artifact for a study of low-rate control-plane denial-of-service
detection in software-defined networks, focused on a "mimicry attacker" (tier
T4) that holds a legitimate identity and paces its traffic to match the
population's own statistics, defeating identity-, location-, and
population-behavior-based detectors alike. The repository contains the
reduced-order stochastic simulator used for the pilot study (eleven
experiments, E0-E3 and E7-E13), the real Ryu/os-ken + Mininet + OVS
controller and traffic generators used for real-testbed validation, all raw
sweep/battery data, and the paper itself.

## Layout

- `browser/` - the interactive/headless simulator.
  - `sim_core.py` - the core detector/simulation logic (**revision 3**: every
    detector decision is computed only from information a real controller
    could actually observe -- see "Ground-truth leakage fix" below).
  - `simulator.html` - the interactive, in-browser version of the same
    simulator, kept in lockstep with `sim_core.py`.
  - `run_sweeps.py` - experiments E0-E3 (quick, non-resumable).
  - `run_sweep_EF_resumable.py` - experiments E7, E8, E13 (checkpoint-resumable:
    safe to kill and restart, skips cells already written to the CSV).
  - `run_sweeps_v2.py` - experiments E9 (Check D hyperparameter grid), E10
    (Isolation Forest ML baseline), E11 (hard ramp variants / coordination),
    E12 (legitimate-burst false positives).
  - `run_all_rev3.py` - single driver that runs every sweep above in order.
  - `sweep_results/` - the current (honest, revision-3) CSV output of all
    eleven sweeps; this is what `paper/extract_numbers.py` and
    `paper/make_figs.py` read.
  - `sweep_results_leaky_v2_backup/` - the earlier (ground-truth-leaking) CSVs,
    kept only to let anyone reproduce the before/after comparison described in
    the paper. Not used for anything else.
- `controller/` - `idguard.py`, the real Ryu/os-ken controller application
  implementing detectors B0-B3 and P0-P3 (including Check D, the per-host
  self-baseline), `idguard.json` (default config), and `run_controller.py`
  (entry point). This is the honest, fully-observable reference
  implementation that `sim_core.py`'s B3 and Check C were corrected to match.
- `net/` - `run.py`, the Mininet topology/orchestration script used to drive
  the real-testbed battery.
- `traffic/` - Scapy-based benign traffic (`services.py`) and attacker
  (`attack.py`) generators for tiers T0-T4, including the ramped-mimicry
  (slow-ramp) attack mode.
- `runs/`
  - `battery/` - the original nine-cell, single-seed real-testbed smoke test
    (three detectors x three attacker conditions) and
    `real_testbed_results.csv`.
  - `battery2/` - the expanded, statistically-powered real-testbed battery:
    5 seeds x 9 detector/tier combinations = 45 runs, raw per-run JSON output.
    This is what `paper/battery2_agg.csv` / `battery2_per_run.csv` are
    aggregated from, and what Section VII of the paper actually reports.
  - `run_battery2.sh`, `run_battery2_resume.sh` - drivers for the battery2
    runs (resumable: safe to re-run, skips cells already completed).
- `paper/` - the full paper and everything that builds it.
  - `paper.tex` (IEEEtran), `references.bib`, compiled `paper.pdf`.
  - `numbers.json` - every number quoted in the paper's prose, extracted
    mechanically from the sweep CSVs and battery2 data.
  - `extract_numbers.py` - rebuilds `numbers.json` from
    `browser/sweep_results/*.csv` and `runs/battery2/*.json`.
  - `make_figs.py` - rebuilds every sweep-derived figure in `figs/`.
  - `make_diagrams.py` - rebuilds the architecture/topology diagrams
    (`fig_pipeline.pdf`, `fig_topology.pdf`).
  - `figs/` - all figures as currently embedded in the paper.
  - `battery2_agg.csv`, `battery2_per_run.csv` - aggregated real-testbed
    results (Section VII).
- `docs/research-plan.md` - the working research plan and open-items log.

## Ground-truth leakage fix (revision 3)

An audit found that two detectors in the simulator, B3 and "Check C,"
computed their decision signal from simulation-internal accumulators that
summed traffic strictly by each host's *true* attacker/benign label, plus a
direct read of the configured attacker count -- quantities no real controller
can observe before it has solved detection. The real controller
(`controller/idguard.py`) never had this problem: its B3 implementation
(`_b3_stats`) already classifies purely from each source's own `PacketIn`
count. `sim_core.py` was rewritten so B3 and Check C compute their decisions
only from per-host observed rates, mirroring the real controller exactly.
Every sweep was rerun under the fix; every detection-rate, recall, and
false-positive number in the paper is unchanged from the pre-fix values
(only continuous secondary metrics shift by fractions of a percent, because
the honest detector occasionally flags a window one cycle earlier or later).
The full comparison and the reasoning behind it are documented in the paper
itself (Section V, "Removing ground-truth access from B3 and Check C"), and
`browser/sweep_results_leaky_v2_backup/` preserves the pre-fix data so the
comparison can be reproduced independently.

## Reproducing everything from scratch

```bash
# 1. Regenerate every simulator sweep (a few minutes; the E9 hyperparameter
#    grid is the slow part, ~1900 seeded simulation runs)
cd browser
python3 run_all_rev3.py           # writes sweep_results/*.csv

# 2. Rebuild every number quoted in the paper's prose
cd ../paper
python3 extract_numbers.py        # writes numbers.json

# 3. Rebuild every figure
python3 make_figs.py              # writes figs/*.pdf
python3 make_diagrams.py          # writes fig_pipeline.pdf, fig_topology.pdf

# 4. Recompile the paper
pdflatex paper.tex && bibtex paper && pdflatex paper.tex && pdflatex paper.tex
```

## Reproducing the real-testbed battery

Requires a Linux host with Mininet, Open vSwitch, and a Ryu/os-ken OpenFlow
1.3 controller.

```bash
./runs/run_battery2.sh            # runs all 45 cells (5 seeds x 9 configs)
```

Each `runs/battery2/*.json` file is one cell's raw output; `run_battery2.sh`
is resumable, so it can be killed and restarted without repeating completed
cells. The original nine-cell, single-seed `runs/battery/` smoke test can
still be run directly against `net/run.py`:

```bash
cd net
sudo python3 run.py --config ../runs/battery/P3_T4fast.json
```

## Where to start reading

1. `browser/sim_core.py` - read the module docstring, then
   `evaluate_window()`. This is where every detector (B0-B3, P0-P3, Checks
   A-D) actually makes its decision.
2. `controller/idguard.py` - the same logic against real traffic; compare
   `_b3_stats`, `_c_score`, `_d_score` against the simulator's equivalents.
3. `traffic/attack.py` - the attacker tiers T0-T4, including the
   population-mimicry/gradual-ramp attacker (T4) that motivates Check D.
4. `paper/paper.tex`, Section IV (Methodology/Design) and Section VI (Pilot
   Study) - every number in Section VI traces back to one of the sweep
   functions in `browser/`.

## Known limitations

See the paper's Limitations and Threats to Validity section for the full
list, including implementation defects the real testbed surfaced that the
single-switch simulator structurally cannot expose, and the trade-offs of
the per-host evaluation model (E9-E12 use 10-20 seeds/cell rather than the
100+ some aggregate-model sweeps could afford, given the higher per-cell
cost of per-host simulation).

## License

Released for research and reproducibility purposes. See individual file
headers for details.
