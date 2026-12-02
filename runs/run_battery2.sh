#!/bin/bash
# Runs the expanded (5-seed) real-testbed battery sequentially.
set -u
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export SDN_VENV=/tmp/venv_osken2/bin
LOG=runs/battery2/battery_run.log
: > "$LOG"
for cfg in runs/battery2/*_s*.json; do
  name=$(basename "$cfg" .json)
  echo "=== $name $(date) ===" | tee -a "$LOG"
  mn -c > /dev/null 2>&1
  timeout 90 python3 net/run.py --config "$cfg" >> "$LOG" 2>&1
  echo "exit=$? $name" | tee -a "$LOG"
done
echo "BATTERY2 COMPLETE" | tee -a "$LOG"
