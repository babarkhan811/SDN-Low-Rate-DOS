"""IDGuard: Ryu-compatible (os-ken) application for the low-rate SDN DoS study.

One application, several detectors (config key "detector"):
  B0 none | B1 Packet-In rate threshold | B2 FloodGuard-style (rate + CPU)
  B3 FloodDefender-style frequency bins | P0 report design (A+B, ARP counts)
  P1 A+B with strong (DHCP) bindings, calibrated threshold | P2 A+B+C

Unit of detection is the attachment point (dpid, in_port). In every topology of
this study one host sits on one port, so a port is a source in the sense of the
metrics. Mitigation is the same response ladder for every detector, so detection
is the only variable: alert -> OpenFlow meter -> timed drop.

B2 and B3 are the author's re-implementations from the papers' descriptions;
none of the original code is public. Treat them as 'in the style of'.
"""
import csv
import json
import math
import os
import signal
import time
from collections import defaultdict, deque

import numpy as np
import psutil

from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from os_ken.lib import hub
from os_ken.lib.packet import arp, dhcp, ethernet, ether_types, ipv4, packet, tcp, udp
from os_ken.ofproto import ofproto_v1_3

NO_BIND, WEAK, STRONG = 0, 1, 2
PRIO_MISS, PRIO_LADDER, PRIO_DROP, PRIO_FLOW, PRIO_SNOOP = 0, 50, 60, 100, 200


def entropy(items):
    if not items:
        return 0.0
    counts = defaultdict(int)
    for it in items:
        counts[it] += 1
    n = float(len(items))
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def window_features(times, dsts, dports, sports, srcs, window_s):
    """Feature vector C uses. Order must match the trained model."""
    n = len(times)
    rate = n / window_s
    ts = np.asarray(sorted(times))
    if n >= 3:
        iat = np.diff(ts)
        cv = float(np.std(iat) / (np.mean(iat) + 1e-9))
    else:
        cv = 0.0
    # frequency-domain component: arrivals binned at 100 ms, spectral peak share
    nb = max(8, int(window_s * 10))
    if n >= 3:
        t0 = ts[-1] - window_s
        hist, _ = np.histogram(ts, bins=nb, range=(t0, ts[-1] + 1e-9))
        spec = np.abs(np.fft.rfft(hist - hist.mean()))[1:]
        peak = float(spec.max() / (spec.sum() + 1e-9)) if spec.size else 0.0
    else:
        peak = 0.0
    return [rate, entropy(dsts), entropy(dports), entropy(sports),
            len(set(srcs)) / max(1, n), cv, peak]


FEATURE_NAMES = ["rate", "H_dst", "H_dport", "H_sport", "src_diversity", "iat_cv", "spec_peak"]


class IDGuard(app_manager.OSKenApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        cfg_path = os.environ.get("IDG_CONFIG", "idguard.json")
        with open(cfg_path) as f:
            self.cfg = json.load(f)
        c = self.cfg
        self.det = c.get("detector", "B0")
        self.W = float(c.get("window_s", 5))
        self.tick = float(c.get("eval_period_s", 1))
        self.idle = int(c.get("idle_timeout", 10))
        self.mitigate = bool(c.get("mitigation", True))
        self.run_dir = c.get("run_dir", ".")
        os.makedirs(self.run_dir, exist_ok=True)
        self.n_min = int(c.get("n_min", 3))
        self.pd_win = float(c.get("port_down_window_s", 10))
        self.w = c.get("w", {"A": 1.0, "B": 1.0, "C": 1.0, "D": 1.0})
        self.tau = float(c.get("p_tau", 1.0))
        self.lad = c.get("ladder", {})
        # Check D (self-baseline, detector P3): per-(dpid,port) EWMA of that
        # source's own Packet-In rate, updated only on windows Check D itself
        # did not flag. Same three constants and the same adaptation rule as
        # sim_core.py's Check D, so the real-testbed run is a like-for-like
        # replication of the simulator's E7 experiment, not a different design.
        self.own_rate_ewma = {}
        self.d_mult = float(c.get("d_mult", 4.0))
        self.d_floor = float(c.get("d_floor", 2.0))
        self.d_alpha = float(c.get("d_alpha", 0.15))
        # Port-role classifier (TopoGuard-style): a (dpid,port) that carries more
        # than one distinct source MAC is an inter-switch/trunk port, not a single
        # host's attachment point. Discovered only by running the real multi-switch
        # testbed -- the single-switch simulator has no such port to misclassify.
        # Without this, every switch a flow transits before its flow rule is
        # installed looks like the host "relocating," and Check B false-fires on
        # ordinary multi-hop forwarding. role: "unknown" | "host" | "trunk".
        self.port_macs = defaultdict(set)
        self.port_role = {}
        self.port_obs = defaultdict(int)
        self.trunk_mac_thresh = int(c.get("trunk_mac_thresh", 2))
        self.host_confirm_obs = int(c.get("host_confirm_obs", 3))
        # Authoritative trunk ports, when the experiment harness provides them
        # (it knows the topology it built). "topology_known" distinguishes "this
        # harness's topology has no trunk ports" (an empty list, still
        # authoritative) from "no ground truth was supplied at all."
        #
        # The MAC-diversity heuristic is a liability, not just a fallback, when
        # ground truth is available: a MAC-spoofing attacker (tier T0) rotates
        # through many fake source addresses from its own single port specifically
        # to defeat identity binding, and that same diversity is indistinguishable
        # from a trunk port multiplexing many real hosts -- the heuristic reclassifies
        # the attacker's own port as "trunk" and the scoring loop then excludes it
        # from every check, A/B/C/D alike, handing a MAC-spoofing attacker a free
        # pass. (Found by running T0 against this classifier on the real testbed;
        # the single-switch simulator has no port-role concept to expose it.) With
        # authoritative topology, every port not in the known trunk list is a
        # single host's edge port by construction, so the heuristic is disabled
        # entirely in that case rather than left to run as a second-guessing
        # overlay. It remains the sole classifier when no topology config is
        # supplied (e.g. a real deployment with no static topology and no LLDP
        # integration yet), where it is the only signal available at all.
        self.topology_known = "trunk_ports" in c
        for dpid, port in c.get("trunk_ports", []):
            self.port_role[(dpid, port)] = "trunk"
        self.datapaths = {}
        self.mac_to_port = defaultdict(dict)
        # per-port Packet-In records: (t, src_mac, src_ip, dst, dport, sport, a_i)
        self.port_rec = defaultdict(lambda: deque(maxlen=20000))
        self.pin_times = deque(maxlen=200000)
        self.src_counts = deque(maxlen=200000)  # (t, src_mac)
        # source binding table: mac -> dict(ip, prov, loc=(dpid,port), seen)
        self.sbt = {}
        for mac, ip in c.get("static_bindings", {}).items():
            self.sbt[mac.lower()] = {"ip": ip, "prov": STRONG, "loc": None, "seen": 0.0, "src": "static"}
        self.port_down = {}   # (dpid, port) -> time of last down event
        self.b_events = defaultdict(lambda: deque(maxlen=1000))  # port -> times
        self.ladder = {}      # port -> dict(stage, flagged_n, clear_n)
        self.meter_ids = {}
        self.model = None
        mp = c.get("model_path")
        if mp and os.path.exists(mp):
            import joblib
            self.model = joblib.load(mp)
        self.proc = psutil.Process(os.getpid())
        self.proc.cpu_percent(None)
        self.pin_proc_ms = []
        self.flow_mods = 0
        self.t_start = time.time()
        self._open_logs()
        hub.spawn(self._loop)
        signal.signal(signal.SIGTERM, self._on_term)

    # ---------- logging ----------
    def _open_logs(self):
        d = self.run_dir
        self.f_win = open(os.path.join(d, "windows.csv"), "w", newline="")
        self.w_win = csv.writer(self.f_win)
        self.w_win.writerow(["ts", "dpid", "port", "n", "A", "B", "C", "D", "S", "flagged"] + FEATURE_NAMES)
        self.f_ev = open(os.path.join(d, "events.csv"), "w", newline="")
        self.w_ev = csv.writer(self.f_ev)
        self.w_ev.writerow(["ts", "kind", "dpid", "port", "detector", "score", "n"])
        self.f_rt = open(os.path.join(d, "rates.csv"), "w", newline="")
        self.w_rt = csv.writer(self.f_rt)
        self.w_rt.writerow(["ts", "packet_in", "cpu_pct", "rss_mb", "sbt_size", "flow_mods", "pin_proc_ms", "b3_share", "b3_nhigh"])

    def _on_term(self, *_):
        try:
            with open(os.path.join(self.run_dir, "sbt.json"), "w") as f:
                json.dump({k: {**v, "loc": list(v["loc"]) if v["loc"] else None}
                           for k, v in self.sbt.items()}, f)
            for fh in (self.f_win, self.f_ev, self.f_rt):
                fh.flush()
                fh.close()
        finally:
            os._exit(0)

    # ---------- switch plumbing ----------
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def _features(self, ev):
        dp = ev.msg.datapath
        ofp, p = dp.ofproto, dp.ofproto_parser
        self.datapaths[dp.id] = dp
        self._add_flow(dp, PRIO_MISS, p.OFPMatch(),
                       [p.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)])
        if self.det != "B0":
            # copy ARP and DHCP to the controller so the binding table can be built
            for match in (p.OFPMatch(eth_type=0x0806),
                          p.OFPMatch(eth_type=0x0800, ip_proto=17, udp_src=68, udp_dst=67),
                          p.OFPMatch(eth_type=0x0800, ip_proto=17, udp_src=67, udp_dst=68)):
                self._add_flow(dp, PRIO_SNOOP, match,
                               [p.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER),
                                p.OFPActionOutput(ofp.OFPP_FLOOD)])

    def _add_flow(self, dp, prio, match, actions, idle=0, hard=0, meter=None):
        ofp, p = dp.ofproto, dp.ofproto_parser
        inst = []
        if meter is not None:
            inst.append(p.OFPInstructionMeter(meter))
        if actions is not None:
            inst.append(p.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions))
        dp.send_msg(p.OFPFlowMod(datapath=dp, priority=prio, match=match, instructions=inst,
                                 idle_timeout=idle, hard_timeout=hard))
        self.flow_mods += 1

    @set_ev_cls(ofp_event.EventOFPPortStatus, MAIN_DISPATCHER)
    def _port_status(self, ev):
        msg = ev.msg
        dp = msg.datapath
        link_down = bool(msg.desc.state & dp.ofproto.OFPPS_LINK_DOWN) or \
            bool(msg.desc.config & dp.ofproto.OFPPC_PORT_DOWN)
        if link_down:
            self.port_down[(dp.id, msg.desc.port_no)] = time.time()

    # ---------- Packet-In ----------
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in(self, ev):
        t0 = time.perf_counter()
        now = time.time()
        msg = ev.msg
        dp = msg.datapath
        ofp, p = dp.ofproto, dp.ofproto_parser
        in_port = msg.match["in_port"]
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None or eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return
        src, dst = eth.src.lower(), eth.dst.lower()
        ip4 = pkt.get_protocol(ipv4.ipv4)
        arp_p = pkt.get_protocol(arp.arp)
        l4 = pkt.get_protocol(tcp.tcp) or pkt.get_protocol(udp.udp)
        src_ip = ip4.src if ip4 else (arp_p.src_ip if arp_p else "0.0.0.0")
        key = (dp.id, in_port)

        if self.det != "B0":
            self._observe(now, key, src, src_ip, dst, ip4, arp_p, l4, pkt)

        # ---- A1: reactive L2 learning with fine-grained flow match ----
        self.mac_to_port[dp.id][src] = in_port
        snooped = self.det != "B0" and (arp_p is not None or pkt.get_protocol(dhcp.dhcp) is not None)
        if snooped:           # the high-priority snoop rule already flooded this packet
            self.pin_times.append(now)
            return
        out = self.mac_to_port[dp.id].get(dst, ofp.OFPP_FLOOD)
        actions = [p.OFPActionOutput(out)]
        if out != ofp.OFPP_FLOOD and ip4 is not None:
            kw = dict(in_port=in_port, eth_src=src, eth_dst=dst, eth_type=0x0800,
                      ipv4_src=ip4.src, ipv4_dst=ip4.dst, ip_proto=ip4.proto)
            if isinstance(l4, tcp.tcp):
                kw.update(tcp_src=l4.src_port, tcp_dst=l4.dst_port)
            elif isinstance(l4, udp.udp):
                kw.update(udp_src=l4.src_port, udp_dst=l4.dst_port)
            self._add_flow(dp, PRIO_FLOW, p.OFPMatch(**kw), actions, idle=self.idle)
        elif out != ofp.OFPP_FLOOD:
            self._add_flow(dp, PRIO_FLOW, p.OFPMatch(in_port=in_port, eth_src=src, eth_dst=dst),
                           actions, idle=self.idle)
        dp.send_msg(p.OFPPacketOut(datapath=dp, buffer_id=ofp.OFP_NO_BUFFER, in_port=in_port,
                                   actions=actions, data=msg.data))
        self.pin_times.append(now)
        self.pin_proc_ms.append((time.perf_counter() - t0) * 1000.0)

    def _observe(self, now, key, src, src_ip, dst, ip4, arp_p, l4, pkt):
        dpid, port = key
        # --- port-role classification: is `key` a single host's edge port, or an
        # inter-switch/trunk port multiplexing many hosts' traffic? Done FIRST,
        # before any binding-table write, because a flooded broadcast (ARP
        # request, DHCP discover) reaches every switch along the tree before
        # per-flow rules converge, including trunk ports. If a trunk-port sighting
        # of a host's own MAC were allowed to seed or move that host's recorded
        # location, every later packet arriving at the host's true, stationary
        # port would look like an unauthorized relocation (a "move" away from
        # the trunk port, with no matching port-down event) — a spurious Check B
        # alert against a host that never moved at all. A port pre-declared
        # trunk via ground-truth topology config is already in self.port_role
        # from __init__, so this classification only needs to refine the
        # remainder with the MAC-diversity heuristic.
        self.port_macs[key].add(src)
        self.port_obs[key] += 1
        if self.topology_known:
            # Ground truth already classified every trunk port at __init__.
            # Anything else is a host's edge port by construction -- confirm it
            # immediately rather than waiting on an observation count, and never
            # let MAC-diversity override this with a guess.
            if key not in self.port_role:
                self.port_role[key] = "host"
        elif len(self.port_macs[key]) >= self.trunk_mac_thresh:
            self.port_role[key] = "trunk"
        elif key not in self.port_role and self.port_obs[key] >= self.host_confirm_obs:
            self.port_role[key] = "host"
        is_trunk = self.port_role.get(key) == "trunk"
        # --- binding table updates (ARP weak, DHCP ACK strong) ---
        # A trunk-port sighting of a MAC is someone else's traffic in transit,
        # not evidence of where that host attaches, so it must never create or
        # move a binding's recorded location.
        d = pkt.get_protocol(dhcp.dhcp)
        if d is not None and self._is_dhcp_ack(d):
            mac = str(d.chaddr).lower()
            self.sbt[mac] = {"ip": d.yiaddr, "prov": STRONG, "loc": None, "seen": now, "src": "dhcp"}
        elif arp_p is not None and arp_p.src_ip != "0.0.0.0" and not is_trunk:
            e = self.sbt.get(src)
            if e is None:
                self.sbt[src] = {"ip": arp_p.src_ip, "prov": WEAK, "loc": (dpid, port), "seen": now, "src": "arp"}
            elif e["ip"] == arp_p.src_ip and e["prov"] < STRONG and e["loc"] is None:
                e["loc"] = (dpid, port)
        # --- binding status of this packet's source ---
        e = self.sbt.get(src)
        if self.det == "P0":   # report design: any ARP/DHCP counts as a binding
            a_i = 0.0 if e is not None else 1.0
        else:                  # strong binding required; weak counts half
            a_i = 1.0 if e is None else (0.5 if e["prov"] == WEAK else 0.0)
            if e is not None and e["ip"] != src_ip and ip4 is not None:
                a_i = 1.0      # bound MAC claiming a different IP
        # --- location check (TopoGuard-style pre-condition) ---
        # Only evaluated at a port this classifier currently believes is a single
        # host's own attachment point; a trunk port's legitimate multi-hop transit
        # traffic is never treated as "this host relocated."
        if e is not None and arp_p is None and d is None and self.port_role.get(key) == "host":
            loc = e["loc"]
            if loc is None:
                e["loc"] = (dpid, port)
            elif loc != (dpid, port):
                down_t = self.port_down.get(loc, 0.0)
                if down_t >= e["seen"] - 1e-6 and now - down_t <= max(self.pd_win, 1.0) * 6:
                    e["loc"] = (dpid, port)          # legitimate migration
                else:
                    self.b_events[key].append(now)   # move without port-down
            e["seen"] = now
        dport = l4.dst_port if l4 is not None else 0
        sport = l4.src_port if l4 is not None else 0
        dst_id = ip4.dst if ip4 else dst
        self.port_rec[key].append((now, src, src_ip, dst_id, dport, sport, a_i))
        self.src_counts.append((now, src))

    @staticmethod
    def _is_dhcp_ack(d):
        try:
            for o in d.options.option_list:
                if o.tag == dhcp.DHCP_MESSAGE_TYPE_OPT and o.value == b"\x05":
                    return True
        except Exception:
            pass
        return False

    # ---------- evaluation loop ----------
    def _loop(self):
        while True:
            hub.sleep(self.tick)
            try:
                self._evaluate()
            except Exception as ex:  # keep the controller alive; log the failure
                self.logger.exception("evaluate failed: %s", ex)

    def _window_rows(self, now):
        rows = {}
        for key, dq in self.port_rec.items():
            while dq and dq[0][0] < now - self.W:
                dq.popleft()
            if dq:
                rows[key] = list(dq)
        return rows

    def _evaluate(self):
        now = time.time()
        rows = self._window_rows(now)
        total_1s = sum(1 for t in self.pin_times if t > now - 1.0)
        cpu = self.proc.cpu_percent(None)
        rss = self.proc.memory_info().rss / 1e6
        pm = float(np.mean(self.pin_proc_ms)) if self.pin_proc_ms else 0.0
        self.pin_proc_ms = []
        share, nhigh = self._b3_stats(now)
        self.w_rt.writerow([f"{now:.3f}", total_1s, f"{cpu:.1f}", f"{rss:.1f}", len(self.sbt),
                            self.flow_mods, f"{pm:.4f}", f"{share:.4f}", nhigh])
        self.f_rt.flush()
        if self.det == "B0":
            return
        flagged = {}
        scores = {}
        # Every detector in this family (B*, P*) scores a (dpid,port) key as if it
        # were a single host's own identity/behavior. That assumption is only
        # valid at a confirmed host edge port: an inter-switch/trunk port
        # multiplexes many hosts' legitimate traffic, and its raw packet count,
        # aggregate rate, and flow-level statistics do not describe any one
        # identity's behavior at all. A trunk port is therefore excluded from
        # candidate flagging in every detector family, not evaluated and scored
        # at zero: it is structurally the wrong unit of analysis, not merely a
        # host that happens to look benign this window.
        host_rows = {key: r for key, r in rows.items() if self.port_role.get(key) != "trunk"}
        if self.det in ("B1", "B2", "B3"):
            alarm = self._global_alarm(now, total_1s, cpu, rows)
            if alarm:
                tot = sum(len(r) for r in host_rows.values()) or 1
                top = sorted(host_rows.items(), key=lambda kv: -len(kv[1]))
                share = float(self.cfg.get("attr_share", 0.2))
                for key, r in top:
                    if len(r) / tot >= share or key == top[0][0]:
                        flagged[key] = float(len(r) / tot)
            for key, r in rows.items():
                scores[key] = (len(r), 0, 0, 0, 0, flagged.get(key, 0.0), None)
        else:
            for key, r in rows.items():
                n = len(r)
                if self.port_role.get(key) == "trunk":
                    scores[key] = (n, 0.0, 0.0, 0.0, 0.0, 0.0, None)
                    continue
                B = 1.0 if any(t > now - self.W for t in self.b_events[key]) else 0.0
                if n < self.n_min and B == 0.0:
                    scores[key] = (n, 0.0, 0.0, 0.0, 0.0, 0.0, None)
                    continue
                A = float(np.mean([x[6] for x in r])) if n >= self.n_min else 0.0
                C, feats = 0.0, None
                if self.det in ("P2", "P3") or self.cfg.get("log_features"):
                    feats = window_features([x[0] for x in r], [x[3] for x in r], [x[4] for x in r],
                                            [x[5] for x in r], [x[1] for x in r], self.W)
                    if self.det in ("P2", "P3"):
                        C = self._c_score(feats) if self.model is not None else self._c_heuristic(feats)
                D = 0.0
                if self.det == "P3":
                    D = self._d_score(key, n)
                S = (self.w["A"] * A + self.w["B"] * B
                     + (self.w.get("C", 1.0) * C if self.det in ("P2", "P3") else 0.0)
                     + (self.w.get("D", 1.0) * D if self.det == "P3" else 0.0))
                scores[key] = (n, A, B, C, D, S, feats)
                if S >= self.tau:
                    flagged[key] = S
        for key, (n, A, B, C, D, S, feats) in scores.items():
            self.w_win.writerow([f"{now:.3f}", key[0], key[1], n, f"{A:.3f}", f"{B:.3f}", f"{C:.3f}",
                                 f"{D:.3f}", f"{S:.3f}", int(key in flagged)] +
                                ([f"{v:.4f}" for v in feats] if feats else [""] * len(FEATURE_NAMES)))
        self.f_win.flush()
        self._ladder_step(now, flagged, {k: v[0] for k, v in scores.items()})

    def _c_score(self, feats):
        m = self.model
        df = float(m["iforest"].decision_function(m["scaler"].transform([feats]))[0])
        return float(np.clip((-df - m["c_lo"]) / max(1e-9, (m["c_hi"] - m["c_lo"])), 0.0, 1.0))

    def _c_heuristic(self, feats):
        """Check C without a pre-trained model: the same rate+regularity combination
        sim_core.py uses, but built from real computed features (spectral peak share
        and inter-arrival coefficient of variation from window_features()) instead of
        a pattern-name lookup table. rate: FEATURE_NAMES[0]; iat_cv: index 5;
        spec_peak: index 6."""
        rate, iat_cv, spec_peak = feats[0], feats[5], feats[6]
        rate_signal = min(1.0, rate / 60.0)
        pattern_signal = min(1.0, 0.6 * spec_peak + 0.4 * min(1.0, 1.0 / (1.0 + iat_cv)))
        return float(np.clip(0.5 * rate_signal + 0.5 * pattern_signal, 0.0, 1.0))

    def _d_score(self, key, n):
        """Check D: per-source self-baseline. Flags a window whose own rate exceeds
        ewma*d_mult + d_floor; the baseline updates only on windows it did not itself
        flag, which is the same adaptation rule (and the same slow-ramp seam) as
        sim_core.py's Check D."""
        own_rate = n / self.W
        ewma = self.own_rate_ewma.get(key, 0.0)
        d_flag = own_rate > (ewma * self.d_mult + self.d_floor)
        if not d_flag:
            self.own_rate_ewma[key] = (1 - self.d_alpha) * ewma + self.d_alpha * own_rate
        return 1.0 if d_flag else 0.0

    def _global_alarm(self, now, total_1s, cpu, rows):
        c = self.cfg
        if self.det == "B1":
            return total_1s > float(c.get("b1_rate_thresh", 150))
        if self.det == "B2":
            return total_1s > float(c.get("b2_rate_thresh", 150)) and cpu > float(c.get("b2_cpu_thresh", 40))
        share, n_high = self._b3_stats(now)
        return n_high >= int(c.get("b3_high_sources", 1)) or share >= float(c.get("b3_share_thresh", 0.5))

    def _b3_stats(self, now):
        """Frequency bins of per-source Packet-In counts over the window:
        share of Packet-Ins from sources in the middle and high bins, and number of high-bin sources."""
        lo, hi = self.cfg.get("b3_bins", [10, 100])
        cnt = defaultdict(int)
        for t, s in self.src_counts:
            if t > now - self.W:
                cnt[s] += 1
        tot = sum(cnt.values())
        if tot == 0:
            return 0.0, 0
        mid = sum(v for v in cnt.values() if lo <= v < hi)
        high = sum(v for v in cnt.values() if v >= hi)
        return (mid + high) / tot, sum(1 for v in cnt.values() if v >= hi)

    # ---------- response ladder ----------
    def _ladder_step(self, now, flagged, counts):
        meter_after = int(self.lad.get("meter_windows", 2))
        drop_after = int(self.lad.get("drop_windows", 3))
        clear_after = int(self.lad.get("clear_windows", 10))
        for key, sc in flagged.items():
            st = self.ladder.setdefault(key, {"stage": 0, "n": 0, "clear": 0})
            st["n"] += 1
            st["clear"] = 0
            if st["n"] == 1:
                self.w_ev.writerow([f"{now:.3f}", "alert", key[0], key[1], self.det, f"{sc:.3f}", counts.get(key, 0)])
                st["stage"] = max(st["stage"], 1)
            if self.mitigate and st["n"] >= meter_after and st["stage"] < 2:
                self._meter(key)
                st["stage"] = 2
                self.w_ev.writerow([f"{now:.3f}", "meter", key[0], key[1], self.det, f"{sc:.3f}", counts.get(key, 0)])
            if self.mitigate and st["n"] >= drop_after and st["stage"] < 3:
                self._drop(key)
                st["stage"] = 3
                self.w_ev.writerow([f"{now:.3f}", "drop", key[0], key[1], self.det, f"{sc:.3f}", counts.get(key, 0)])
        for key, st in list(self.ladder.items()):
            if key in flagged:
                continue
            st["clear"] += 1
            st["n"] = 0
            if st["clear"] >= clear_after and st["stage"] >= 2:
                self._unmeter(key)
                self.w_ev.writerow([f"{now:.3f}", "clear", key[0], key[1], self.det, "0", 0])
                st["stage"] = 0
        self.f_ev.flush()

    def _meter(self, key):
        dp = self.datapaths.get(key[0])
        if dp is None:
            return
        ofp, p = dp.ofproto, dp.ofproto_parser
        mid = self.meter_ids.setdefault(key, len(self.meter_ids) + 1)
        rate = int(self.lad.get("meter_pps", 5))
        dp.send_msg(p.OFPMeterMod(datapath=dp, command=ofp.OFPMC_ADD, flags=ofp.OFPMF_PKTPS,
                                  meter_id=mid, bands=[p.OFPMeterBandDrop(rate=rate, burst_size=rate)]))
        self._add_flow(dp, PRIO_LADDER, p.OFPMatch(in_port=key[1]),
                       [p.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)], meter=mid)

    def _drop(self, key):
        dp = self.datapaths.get(key[0])
        if dp is None:
            return
        p = dp.ofproto_parser
        self._add_flow(dp, PRIO_DROP, p.OFPMatch(in_port=key[1]), [],
                       hard=int(self.lad.get("drop_timeout_s", 30)))

    def _unmeter(self, key):
        dp = self.datapaths.get(key[0])
        if dp is None:
            return
        ofp, p = dp.ofproto, dp.ofproto_parser
        dp.send_msg(p.OFPFlowMod(datapath=dp, command=ofp.OFPFC_DELETE, out_port=ofp.OFPP_ANY,
                                 out_group=ofp.OFPG_ANY, priority=PRIO_LADDER,
                                 match=p.OFPMatch(in_port=key[1])))
