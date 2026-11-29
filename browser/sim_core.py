"""Headless Python port of simulator.html's model, kept in lockstep with it, so the
sweeps below reflect exactly what the published browser simulator does (including the
PPS_PER_MBPS / CPU_CAP_PPS correction). Not the real Ryu/Mininet testbed -- see caveats
in the doc's Results section.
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
    """Attack-phase duration for this cell: overridable per-Cfg (attack_s) so a
    patient, slow-ramping T4 can be given a realistically longer window than the
    60 s default used for T0-T3, without changing those cells' behavior."""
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
    n: int = 50
    attack_s: float = None    # override attack-phase duration (seconds); None = use global ATTACK
    ramp_s: float = 0.0       # T4 only: seconds to linearly ramp from 0 to full rate
    d_mult: float = 4.0       # Check D: flag if own-rate > ewma*d_mult + d_floor
    d_floor: float = 2.0      # pps floor so near-zero baselines don't trivially flag
    d_alpha: float = 0.15     # Check D: EWMA smoothing factor, updated only on clear windows


@dataclass
class S:
    rng: random.Random
    t: float = 0.0
    phase: str = "idle"
    b_events: int = 0
    window_acc: float = 0.0
    wr_benign: float = 0.0
    wr_attacker: float = 0.0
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
    recent_lat: list = field(default_factory=list)
    flagged_windows: int = 0
    total_windows: int = 0
    own_rate_ewma: float = None
    d_flagged_windows: int = 0


def attacker_inst_rate(s, c, dt):
    if c.tier == "none" or phase_at(s.t, eff_attack(c)) != "attack":
        return 0.0
    rate = c.rate * s.attack_mult
    pattern = c.pattern
    if pattern == "const":
        inst = rate
    elif pattern == "burst":
        cycle_pos = (s.t - WARM) % 5
        inst = rate * 5 if cycle_pos < 1 else 0.0
    else:
        period = max(1.0, c.idle - 1)
        s.periodic_acc += dt
        if s.periodic_acc >= period:
            s.periodic_acc = 0.0
            s.periodic_budget = rate * period
        instant = min(s.periodic_budget, rate * period * (dt / 0.2)) if s.periodic_budget > 0 else 0.0
        s.periodic_budget = max(0.0, s.periodic_budget - instant)
        inst = instant / dt
    if c.ramp_s and c.ramp_s > 0:
        t_into_attack = s.t - WARM
        ramp_factor = min(1.0, max(0.0, t_into_attack / c.ramp_s))
        inst *= ramp_factor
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
        # T4 is a compromised host with a valid, pre-existing identity/location
        # binding (like T2) -- its only distinguishing move is behavioral mimicry,
        # not spoofing or relocation. So checks A and B see nothing unusual.
        return 0.0, 0.0
    return 0.0, 0.0


def evaluate_window(s, c, total_now, cpu_util):
    atk_share = s.wr_attacker / max(1e-9, s.wr_benign + s.wr_attacker)
    atk_per_src = (s.wr_attacker / WINDOW_S) / max(1, c.k)
    flagged = False

    if c.detector == "B0":
        pass
    elif c.detector == "B1":
        flagged = total_now > 150
    elif c.detector == "B2":
        flagged = total_now > 150 and cpu_util * 100 > 40
    elif c.detector == "B3":
        lo, hi = 10, 100
        mid = atk_share if lo <= atk_per_src < hi else 0.0
        high = atk_share if atk_per_src >= hi else 0.0
        flagged = (mid + high) >= 0.5 or (atk_per_src >= hi and c.k <= 4)
    else:
        A, B = binding_score(c, s.wr_attacker > 0)
        Bv = 1.0 if s.b_events > 0 else 0.0
        C = 0.0
        if c.detector in ("P2", "P3") and s.wr_attacker > 0:
            rate_signal = min(1.0, atk_per_src / 60.0)
            pattern_signal = {"periodic": 0.8, "burst": 0.55}.get(c.pattern, 0.25)
            C = min(1.0, 0.5 * rate_signal + 0.5 * pattern_signal)
        D = 0.0
        own_rate = s.wr_attacker / WINDOW_S
        if c.detector == "P3":
            if s.own_rate_ewma is None:
                s.own_rate_ewma = 0.0
            d_flag = own_rate > (s.own_rate_ewma * c.d_mult + c.d_floor)
            D = 1.0 if d_flag else 0.0
            if d_flag:
                s.d_flagged_windows += 1
            else:
                # Baseline adapts only on windows Check D itself did not flag --
                # this is what leaves a patient, slow-ramping adversary a seam
                # (see T4 + ramp_s): each sub-threshold step quietly raises the
                # bar for the next one.
                s.own_rate_ewma = (1 - c.d_alpha) * s.own_rate_ewma + c.d_alpha * own_rate
        score = A + Bv + (C if c.detector in ("P2", "P3") else 0.0) + D
        flagged = score >= 1.0
        if Bv > 0 and s.wr_attacker == 0:
            s.false_alerts += 1
        if c.detector == "P3" and D > 0 and s.wr_attacker == 0:
            s.false_alerts += 1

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
    for _ in range(steps):
        s.t += DT
        phase = phase_at(s.t, atk_dur)
        s.phase = phase

        benign_base = max(2.0, c.n * 0.22)
        benign_rate = max(0.0, benign_base + rng.gauss(0, 1) * math.sqrt(benign_base) * 0.6)
        attack_rate = attacker_inst_rate(s, c, DT)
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
        s.wr_benign += benign_rate * DT
        s.wr_attacker += attack_rate * DT
        if s.window_acc >= WINDOW_S:
            evaluate_window(s, c, total, cpu_util)
            s.window_acc = 0.0
            s.wr_benign = 0.0
            s.wr_attacker = 0.0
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
