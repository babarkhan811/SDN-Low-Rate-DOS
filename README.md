# Mimicry-Resistant Detection of Low-Rate Control-Plane DoS in SDN

Research artifact for a study of low-rate control-plane denial-of-service
detection in software-defined networks, focused on a "mimicry attacker" (tier
T4) that holds a legitimate identity and paces its traffic to match the
population's own statistics, defeating identity-, location-, and
population-behavior-based detectors alike. The repository contains the
reduced-order stochastic simulator used for the pilot study, the real
Ryu/os-ken + Mininet + OVS controller and traffic generators used for
real-testbed validation, all raw sweep/battery data, and the paper itself.

## Layout

- `browser/` — the interactive/headless simulator (`sim_core.py`,
  `run_sweeps.py`, `simulator.html`) and `sweep_results/`, the raw CSV output
  of all eight simulator sweeps (E0–E3, E7, E8).
- `controller/` — `idguard.py`, the real Ryu/os-ken controller application
  implementing detectors B0–B3 and P0–P3 (including Check D, the per-host
  self-baseline), `idguard.json` (default config), and `run_controller.py`
  (entry point).
- `net/` — `run.py`, the Mininet topology/orchestration script used to drive
  the real-testbed battery.
- `traffic/` — Scapy-based benign traffic (`services.py`) and attacker
  (`attack.py`) generators for tiers T0–T4, including the ramped-mimicry
  (slow-ramp) attack mode.
- `runs/battery/` — the nine-cell real-testbed validation battery: one config
  JSON per cell (three detectors × three attacker conditions) and
  `real_testbed_results.csv`, the summary table reproduced in the paper.
- `paper/` — the full paper: `paper.tex` (IEEEtran), `references.bib`,
  `figs/` (all figures, generated directly from the CSVs and configs in this
  repository), and a compiled `paper.pdf`.
- `docs/research-plan.md` — the working research plan and open-items log.

## Reproducing the simulator results

```
cd browser
python3 run_sweeps.py          # regenerates sweep_results/*.csv
```

## Reproducing the real-testbed battery

Requires a Linux host with Mininet, Open vSwitch, and a Ryu/os-ken OpenFlow
1.3 controller. Each `runs/battery/*.json` file is a battery-cell config
(detector × attacker-tier) consumed by `net/run.py`:

```
cd net
sudo python3 run.py --config ../runs/battery/P3_T4fast.json
```

Each run reproduces one row of `runs/battery/real_testbed_results.csv`.

## Known limitations

The real-testbed battery is a single-seed smoke test (one seed per cell, a
20 s attack window), not a statistically powered replication; the paired-seed
statistics in the paper come entirely from the simulator. See the paper's
Limitations and Threats to Validity section for the full list, including
three implementation defects the real testbed surfaced (and this repository's
code already has the fixes for) that the single-switch simulator structurally
cannot expose.

## License

Released for research and reproducibility purposes. See individual file
headers for details.
