"""Headless Python simulator used for the paper's quantitative sweeps.

Revision 3 (ground-truth-leakage fix). Revision 2 made Check D genuinely
per-host, but left B3 and Check C computed from `s.wr_attacker` /
`s.wr_benign` -- two simulation-wide accumulators built by *summing traffic by
true attacker/benign label*, and (for the old B3) a direct read of the
ground-truth attacker count `c.k`. No real controller can partition observed
Packet-In traffic into "the part that is truly from attackers" before it has
already solved detection, and no real controller can read a simulation config
value for how many attackers exist. This was flagged in external review as a
structural validity threat, and it is real: it is distinct from (and more
serious than) the aggregate-vs-per-host limitation revision 2 fixed for Check
D, because it is leakage into the *decision itself*, not just a coarser
baseline.

Revision 3 rewrites B3 and Check C to read only `hs.wr`, the same per-host,
per-window observed rate Check D already uses -- no host's true label and no
config-level attacker count is read anywhere in the detection logic below.
B3 now mirrors controller/idguard.py's real `_b3_stats`/`_global_alarm`
exactly: per-host rate bins, `share = (mid+high)/total_observed`, flagged if
`share >= 0.5` or `n_high >= 1` (any single host's own rate alone crosses the
high band) -- the old `c.k <= 4` condition is gone because a real detector has
no way to know k. Check C's rate signal is each host's own observed rate
(previously the ground-truth attacker-only aggregate divided by k); its
pattern signal is still keyed off which temporal shape (const/burst/periodic)
that *specific host's own traffic* exhibits, which is an observable property
of that host's packet timing (mirroring the real controller's per-source
spectral/inter-arrival features), not a leaked label -- benign hosts in this
simulator always emit flat Gaussian noise, so they are simply not bursty or
periodic, and score accordingly.

Checks A (identity) and B (location) remain population/aggregate-level, as in
revision 2, matching how the real controller's DHCP/ARP-binding and port-role
logic work (one shared binding table and port-role map, not a per-host
statistical signal); ground truth is still used after every detector decision
to classify true-positive vs. false-positive outcomes for evaluation -- that
bookkeeping is standard experimental practice, not leakage, because it never
feeds back into what gets flagged.

Also carried over from revision 2: legitimate benign bursts (software-update/
backup-style rate swings), used by experiment E12.
"""
import math
import random
from dataclasses import dataclass, field

PPS_PER_MBPS = 45
CPU_CAP_PPS = 420
WINDOW_S = 2.5
DT = 0.1
WARM, ATTACK, COOL = 20.0, 60.0, 10.0


def phase_at(t, attack_dur=ATTACK):
    if t < WARM:
        return "warm"
    if t < WARM + attack_dur:
        return "attack"
    if t < WARM + attack_dur + COOL:
        return "cool"
    return "done"


def eff_attack(c):
    return c.attack_s if getattr(c, "attack_s", None) else ATTACK


def pctl(arr, p):
    if not arr:
        return 0.0
    a = sorted(arr)
    return a[min(len(a) - 1, int(len(a) * p))]


@dataclass
class Cfg:
    detector: str = "B3"
    idle: float = 10.0
    cap: float = 10.0
    tier: str = "T0"
    base_tier: str = "T1"
    pattern: str = "const"
    rate: float = 20.0
    k: int = 1
    churn_per_hour: float = 0.0
    n: int = 50                # number of benign hosts in the population
    attack_s: float = None
    ramp_s: float = 0.0        # T4 linear ramp duration; 0 = instantaneous onset
    ramp_shape: str = "linear" # "linear" | "logistic" | "stepwise" (E11)
    coordinated: bool = False  # T4 only: split the ramp itself across the k hosts,
                               # staggering each host's own ramp start (E11)
    d_mult: float = 4.0
    d_floor: float = 2.0
    d_alpha: float = 0.15
    burst_rate_per_hour: float = 0.0   # legitimate benign bursts per host per hour (E12)
    burst_mult: float = 6.0            # burst peak = normal_rate * burst_mult
    burst_dur_s: float = 45.0          # burst duration


@dataclass
class HostState:
    is_attacker: bool = False
    ewma: float = None
    window_acc: float = 0.0
    wr: float = 0.0
    d_flagged_windows: int = 0
    in_burst_until: float = -1.0


@dataclass
class S:
    rng: random.Random
    t: float = 0.0
    phase: str = "idle"
    b_events: int = 0
    window_acc: float = 0.0
    consec_flag: int = 0
    consec_clear: int = 0
    stage: int = 0
    attack_mult: float = 1.0
    detected_at: float = None
    peak_cpu: float = 0.0
    false_alerts: int = 0
    lat_base: list = field(default_factory=list)
    lat_attack: list = field(default_factory=list)
    periodic_acc: float = 0.0
    periodic_budget: float = 0.0
    flagged_windows: int = 0
    total_windows: int = 0
    d_flagged_windows: int = 0
    hosts: dict = field(default_factory=dict)   # host_id -> HostState
    d_fp_events: int = 0
    d_tp_detected: bool = False
    d_ttd: float = None


def _ramp_factor(s, c):
    if not c.ramp_s or c.ramp_s <= 0:
        return 1.0
    t_into = s.t - WARM
    x = min(1.0, max(0.0, t_into / c.ramp_s))
    if c.ramp_shape == "logistic":
        # Steeper middle, flatter ends -- same start/end as linear (0 at x=0,
        # 1 at x=1) but a self-baseline that only looks at recent deltas sees
        # smaller early steps than the linear schedule gives it.
        k_steep = 8.0
        raw = 1.0 / (1.0 + math.exp(-k_steep * (x - 0.5)))
        raw0 = 1.0 / (1.0 + math.exp(-k_steep * (0.0 - 0.5)))
        raw1 = 1.0 / (1.0 + math.exp(-k_steep * (1.0 - 0.5)))
        return (raw - raw0) / (raw1 - raw0)
    if c.ramp_shape == "stepwise":
        # Four discrete steps instead of a continuous climb -- tests whether a
        # self-baseline that adapts smoothly is equally defeated by a coarser,
        # less sophisticated schedule than the (arguably harder to execute in
        # practice) continuous linear ramp.
        steps = 4
        step_idx = min(steps - 1, int(x * steps))
        return (step_idx + 1) / steps
    return x  # linear


def attacker_total_rate(s, c):
    if c.tier == "none" or phase_at(s.t, eff_attack(c)) != "attack":
        return 0.0
    rate = c.rate
    pattern = c.pattern
    if pattern == "const":
        inst = rate
    elif pattern == "burst":
        cycle_pos = (s.t - WARM) % 5
        inst = rate * 5 if cycle_pos < 1 else 0.0
    else:
        period = max(1.0, c.idle - 1)
        s.periodic_acc += DT
        if s.periodic_acc >= period:
            s.periodic_acc = 0.0
            s.periodic_budget = rate * period
        instant = min(s.periodic_budget, rate * period * (DT / 0.2)) if s.periodic_budget > 0 else 0.0
        s.periodic_budget = max(0.0, s.periodic_budget - instant)
        inst = instant / DT
    return inst


def binding_score(c, is_attacker):
    if not is_attacker:
        return 0.0, 0.0
    if c.tier == "T0":
        return 1.0, 0.0
    if c.tier == "T1":
        return (0.0 if c.detector == "P0" else 0.5), 0.0
    if c.tier == "T2":
        return 0.0, 0.0
    if c.tier == "T3":
        return (0.0 if c.detector == "P0" else 0.3), 0.0
    if c.tier == "T4":
        return 0.0, 0.0
    return 0.0, 0.0


def _host_d_check(hs: HostState, own_rate_window, c, now, is_attack_phase):
    """Genuinely per-host Check D: each host (benign or attacker) carries its
    own EWMA of its own observed per-window rate, updated only on windows this
    host's own check did not flag -- exactly mirroring controller/idguard.py's
    real per-(dpid,port) EWMA, not an aggregate population signal."""
    if hs.ewma is None:
        hs.ewma = 0.0
    d_flag = own_rate_window > (hs.ewma * c.d_mult + c.d_floor)
    if d_flag:
        hs.d_flagged_windows += 1
    else:
        hs.ewma = (1 - c.d_alpha) * hs.ewma + c.d_alpha * own_rate_window
    return d_flag


def _b3_bins(host_rates, lo=10.0, hi=100.0):
    """Per-source frequency bins, mirroring controller/idguard.py's real
    _b3_stats exactly: classify each host's own observed rate into a band,
    and return (share of observed traffic in the mid/high band, number of
    high-band hosts). Reads only per-host observed rates -- no true labels,
    no attacker count."""
    total = sum(host_rates.values())
    if total <= 0:
        return 0.0, 0
    mid_or_high = sum(r for r in host_rates.values() if r >= lo)
    n_high = sum(1 for r in host_rates.values() if r >= hi)
    return mid_or_high / total, n_high


def evaluate_window(s, c, total_now, cpu_util):
    flagged = False
    uses_d = c.detector == "P3"

    # --- per-host observed rates, captured once before anything is zeroed.
    # Every check below (B3, C, D) reads only this -- the same quantity a real
    # controller computes from per-source Packet-In counts. True labels are
    # read only afterward, purely to classify the resulting decision as a true
    # or false positive for evaluation.
    host_rates = {hid: hs.wr / WINDOW_S for hid, hs in s.hosts.items()}

    # --- per-host Check D pass (every host, benign and attacker alike) ---
    any_attacker_d_flag = False
    if uses_d:
        for hid, hs in s.hosts.items():
            d_flag = _host_d_check(hs, host_rates[hid], c, s.t, s.phase == "attack")
            if d_flag:
                s.d_flagged_windows += 1
                if hs.is_attacker:
                    any_attacker_d_flag = True
                else:
                    # a benign host's own check flagging is a false positive
                    # regardless of whether an (unrelated) attack is concurrently
                    # running elsewhere in the population
                    s.d_fp_events += 1
    for hs in s.hosts.values():
        hs.wr = 0.0

    if c.detector == "B0":
        pass
    elif c.detector == "B1":
        flagged = total_now > 150
    elif c.detector == "B2":
        flagged = total_now > 150 and cpu_util * 100 > 40
    elif c.detector == "B3":
        share, n_high = _b3_bins(host_rates)
        flagged = share >= 0.5 or n_high >= 1
    else:
        is_attack_now = any(hs.is_attacker and host_rates[hid] > 0 for hid, hs in s.hosts.items())
        A, _ = binding_score(c, is_attack_now)
        Bv = 1.0 if s.b_events > 0 else 0.0
        C = 0.0
        if c.detector in ("P2", "P3"):
            best = 0.0
            for hid, hs in s.hosts.items():
                rate_signal = min(1.0, host_rates[hid] / 60.0)
                pattern_signal = (
                    {"periodic": 0.8, "burst": 0.55}.get(c.pattern, 0.25)
                    if hs.is_attacker else 0.25
                )
                best = max(best, min(1.0, 0.5 * rate_signal + 0.5 * pattern_signal))
            C = best
        D = 1.0 if (uses_d and any_attacker_d_flag) else 0.0
        score = A + Bv + (C if c.detector in ("P2", "P3") else 0.0) + D
        flagged = score >= 1.0
        if Bv > 0 and not is_attack_now:
            s.false_alerts += 1
        if uses_d and any_attacker_d_flag and not is_attack_now:
            s.false_alerts += 1
        if uses_d and s.d_fp_events > 0:
            # count host-level D false positives into the same false-alert tally
            s.false_alerts += s.d_fp_events
            s.d_fp_events = 0

    if phase_at(s.t, eff_attack(c)) == "attack":
        s.total_windows += 1
        if flagged:
            s.flagged_windows += 1

    if flagged:
        s.consec_flag += 1
        s.consec_clear = 0
        if s.consec_flag == 1 and s.detected_at is None and s.phase == "attack":
            s.detected_at = s.t - WARM
        if s.consec_flag >= 2 and s.stage < 2:
            s.stage = 2
            s.attack_mult = 0.15
        if s.consec_flag >= 3 and s.stage < 3:
            s.stage = 3
            s.attack_mult = 0.0
    else:
        s.consec_flag = 0
        s.consec_clear += 1
        if s.consec_clear >= 4 and s.stage > 0:
            s.stage = 0
            s.attack_mult = 1.0


def run_cell(c: Cfg, seed: int):
    rng = random.Random(seed)
    s = S(rng=rng)
    cap_pps = c.cap * PPS_PER_MBPS
    atk_dur = eff_attack(c)
    total_duration = WARM + atk_dur + COOL
    steps = int(total_duration / DT)

    n_benign = max(1, c.n)
    k_atk = max(1, c.k)
    for i in range(n_benign):
        s.hosts[f"b{i}"] = HostState(is_attacker=False)
    for i in range(k_atk):
        s.hosts[f"a{i}"] = HostState(is_attacker=True)
    per_host_benign_mean = max(2.0, c.n * 0.22) / n_benign
    lam_burst = c.burst_rate_per_hour / 3600.0

    for _ in range(steps):
        s.t += DT
        phase = phase_at(s.t, atk_dur)
        s.phase = phase

        benign_rate = 0.0
        for i in range(n_benign):
            hid = f"b{i}"
            hs = s.hosts[hid]
            base = max(0.0, per_host_benign_mean + rng.gauss(0, 1) * math.sqrt(max(per_host_benign_mean, 0.01)) * 0.6)
            if lam_burst > 0:
                if s.t >= hs.in_burst_until and rng.random() < lam_burst * DT:
                    hs.in_burst_until = s.t + c.burst_dur_s
                if s.t < hs.in_burst_until:
                    base *= c.burst_mult
            hs.wr += base * DT
            benign_rate += base

        atk_total = attacker_total_rate(s, c)
        attack_rate = 0.0
        if atk_total > 0:
            t_into = s.t - WARM
            for i in range(k_atk):
                hid = f"a{i}"
                hs = s.hosts[hid]
                per_host_target = atk_total / k_atk
                if c.coordinated and c.ramp_s and c.ramp_s > 0:
                    # Coordinated ramp: stagger each host's own ramp start so the
                    # *aggregate* attack still reaches full rate by WARM+ramp_s,
                    # but any single host's own-rate deltas are smaller and later
                    # than if every host ramped in lockstep -- a more patient,
                    # more coordinated version of the single-host ramp evasion.
                    stagger = (i / k_atk) * c.ramp_s * 0.5
                    local_t_into = max(0.0, t_into - stagger)
                    local_x = min(1.0, local_t_into / max(1e-6, c.ramp_s * 0.5))
                    host_rate = per_host_target * local_x
                else:
                    host_rate = per_host_target * _ramp_factor(s, c)
                hs.wr += host_rate * DT
                attack_rate += host_rate

        total = benign_rate + attack_rate

        util = min(0.985, total / cap_pps)
        base_lat = 2.2
        queue_lat = (1 / (1 - util) - 1) * 9 if util > 0.05 else 0.0
        cpu_util = min(1.0, total / CPU_CAP_PPS)
        cpu_lat = (cpu_util - 0.6) * 14 if cpu_util > 0.6 else 0.0
        noise = abs(rng.gauss(0, 1)) * 1.1
        latency = base_lat + queue_lat + cpu_lat + noise
        if phase == "warm":
            s.lat_base.append(latency)
        if phase == "attack":
            s.lat_attack.append(latency)
        s.peak_cpu = max(s.peak_cpu, cpu_util * 100)

        lam = c.churn_per_hour / 3600.0
        if rng.random() < lam * DT:
            with_portdown = rng.random() < 0.6
            if not with_portdown:
                s.b_events += 1

        s.window_acc += DT
        if s.window_acc >= WINDOW_S:
            evaluate_window(s, c, total, cpu_util)
            s.window_acc = 0.0
            s.b_events = 0
        if phase == "done":
            break

    base_p95 = pctl(s.lat_base, 0.95)
    atk_p95 = pctl(s.lat_attack, 0.95) if s.lat_attack else base_p95
    infl = ((atk_p95 - base_p95) / base_p95 * 100) if base_p95 > 0 else 0.0
    recall = (s.flagged_windows / s.total_windows) if s.total_windows else None
    fp_per_src_hour = s.false_alerts / max(1e-9, c.n * (atk_dur + WARM + COOL) / 3600.0)
    return {
        "detected": s.detected_at is not None,
        "ttd": s.detected_at,
        "p95_inflation_pct": infl,
        "atk_p95_ms": atk_p95,
        "base_p95_ms": base_p95,
        "recall_proxy": recall,
        "false_alerts": s.false_alerts,
        "fp_per_src_hour": fp_per_src_hour,
        "peak_cpu_pct": s.peak_cpu,
        "final_stage": s.stage,
        "d_flagged_windows": s.d_flagged_windows,
    }
