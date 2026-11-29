#!/usr/bin/python3.12
"""Run one experiment cell on Mininet + Open vSwitch + the IDGuard controller.

Needs root, Mininet, Open vSwitch (userspace datapath here: no kernel module),
and a Python venv with os-ken, scapy, numpy, scikit-learn, psutil.
Usage:  python3.12 net/run.py --config runs/cell.json
"""
import argparse
import json
import os
import random
import signal
import subprocess
import sys
import threading
import time
from functools import partial

from mininet.link import Link, TCLink
from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import Node, OVSSwitch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VENV = os.environ.get("SDN_VENV", "/tmp/venv12/bin")
PY = os.path.join(VENV, "python")
SVC = os.path.join(ROOT, "traffic", "services.py")
ATK = os.path.join(ROOT, "traffic", "attack.py")
CTRL = os.path.join(ROOT, "controller", "idguard.py")
CTL_IP_ROOT, CTL_IP_C0 = "10.255.0.1", "10.255.0.2"

DEFAULTS = dict(
    detector="B0", tier="none", base_tier="T1", rate=20.0, pattern="const", fields="all",
    k_sources=1, seed=1, n_hosts=50, churn_per_hour=0, warmup_s=60, attack_s=180, cooldown_s=5,
    cap_mbps=10.0, idle_timeout=10, static_frac=0.1, static_registered=True, mitigation=True,
    flows_per_s=0.2, probe_interval=0.1, epochs=6, epoch_s=10.0, topo="TP1", app="A1",
    window_s=5, table_limit=2000, model_path=None, ctrl={}, ladder={}, ramp_s=0.0,
)


def sh(cmd, check=False):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, check=check)


def sysfs(dev, stat):
    try:
        return int(open(f"/sys/class/net/{dev}/statistics/{stat}").read())
    except OSError:
        return 0


class Run:
    def __init__(self, cfg):
        self.cfg = {**DEFAULTS, **cfg}
        c = self.cfg
        self.dir = c["out_dir"]
        os.makedirs(self.dir, exist_ok=True)
        self.rng = random.Random(c["seed"])
        self.procs = []
        self.files = []
        self.churn_log = []
        self.stop_churn = threading.Event()

    # ---------- build ----------
    def build(self):
        c = self.cfg
        if c["topo"] != "TP1" or c["app"] != "A1":
            raise NotImplementedError("only TP1 + A1 are implemented; TP2 and A2 need topology discovery")
        sh("ovs-vsctl --if-exists del-br s1; for b in $(ovs-vsctl list-br); do ovs-vsctl --if-exists del-br $b; done")
        sw_cls = partial(OVSSwitch, datapath="user", protocols="OpenFlow13", failMode="secure")
        net = Mininet(controller=None, switch=sw_cls, link=Link, autoSetMacs=True, build=False,
                      waitConnected=False)
        n = c["n_hosts"]
        leaves = ["s2", "s3", "s4", "s5"]
        net.addSwitch("s1")
        core_links = []
        for s in leaves:
            net.addSwitch(s)
            core_links.append(net.addLink(net.get("s1"), net.get(s), cls=Link))
        self.host_leaf = {}
        for i in range(1, n + 1):
            ip = f"10.0.{(i - 1) // 250}.{(i - 1) % 250 + 1}/16"
            h = net.addHost(f"h{i}", ip=ip)
            leaf = leaves[min(3, (i - 1) * 4 // n)]
            net.addLink(h, net.get(leaf), cls=Link)
            self.host_leaf[h.name] = leaf
        self.c0 = net.addHost("c0", ip=None)
        self.root = Node("root", inNamespace=False)
        TCLink(self.root, self.c0, intfName1="ctl0", intfName2="ctl1", bw=c["cap_mbps"],
               max_queue_size=200)
        self.net = net
        net.start()
        self.root.cmd(f"ip addr add {CTL_IP_ROOT}/24 dev ctl0; ip link set ctl0 up")
        self.c0.cmd(f"ip addr add {CTL_IP_C0}/24 dev ctl1; ip link set ctl1 up; ip link set lo up")
        # Ground-truth inter-switch ("trunk") ports: every port on either end of an
        # s1<->leaf link. Passed to the controller so Check B's location binding is
        # evaluated only at genuine host-facing edge ports -- known from how we built
        # the topology, the same way a real operator's controller is configured with
        # its own infrastructure's inter-switch interfaces (or learns them via LLDP;
        # we don't need LLDP discovery since we are the topology's author here).
        self.trunk_ports = []
        for link in core_links:
            for intf in (link.intf1, link.intf2):
                dpid = int(intf.node.dpid, 16)
                port = int(sh(f"ovs-vsctl get Interface {intf.name} ofport").stdout.strip() or -1)
                if port > 0:
                    self.trunk_ports.append([dpid, port])

    def roles(self):
        c, n = self.cfg, self.cfg["n_hosts"]
        names = [f"h{i}" for i in range(1, n + 1)]
        k = c["k_sources"] if c["tier"] != "none" else 0
        self.attackers = names[n - k:] if k else []
        self.dhcp_srv, self.probe_host = "h1", "h2"
        self.echo = f"h{n // 2}"
        special = {self.dhcp_srv, self.probe_host, self.echo, *self.attackers}
        self.benign = [h for h in names if h not in special]
        n_static = int(round(c["static_frac"] * len(self.benign)))
        self.static_hosts = set(self.rng.sample(self.benign, n_static)) if n_static else set()

    def host_info(self, name):
        h = self.net.get(name)
        return {"name": name, "mac": h.MAC().lower(), "ip": h.IP(), "intf": h.defaultIntf().name}

    # ---------- controller ----------
    def start_controller(self):
        c = self.cfg
        cfgf = os.path.join(self.dir, "idguard.json")
        statics = {}
        if c["static_registered"]:
            for hn in self.static_hosts:
                i = self.host_info(hn)
                statics[i["mac"]] = i["ip"]
        # The DHCP server itself is infrastructure, not a DHCP client: it only
        # ever replies to broadcast DHCP requests, so it never sends the ARP or
        # DHCP-client traffic Check A's identity binding snoops on, and would be
        # permanently and falsely scored as "unbound" (A=1.0) on every packet it
        # sends, however long the system runs. A real operator registers their
        # own infrastructure's address the same way they would a static host, so
        # it is pre-registered here too, independent of the static_frac/
        # static_registered experimental condition (which concerns ordinary
        # benign hosts, not infrastructure).
        i = self.host_info(self.dhcp_srv)
        statics[i["mac"]] = i["ip"]
        conf = {"detector": c["detector"], "run_dir": self.dir, "window_s": c["window_s"],
                "idle_timeout": c["idle_timeout"], "mitigation": c["mitigation"],
                "static_bindings": statics, "model_path": c["model_path"], "ladder": c["ladder"],
                "trunk_ports": self.trunk_ports}
        conf.update(c["ctrl"])
        json.dump(conf, open(cfgf, "w"), indent=1)
        env = dict(os.environ, IDG_CONFIG=cfgf, PYTHONUNBUFFERED="1")
        log = open(os.path.join(self.dir, "controller.log"), "w")
        self.files.append(log)
        cmd = ["taskset", "-c", "0", os.path.join(VENV, "osken-manager"),
               "--ofp-listen-host", CTL_IP_C0, "--ofp-tcp-listen-port", "6653", CTRL]
        self.ctrl_proc = self.c0.popen(cmd, stdout=log, stderr=subprocess.STDOUT, env=env)
        time.sleep(3)

    def connect_switches(self):
        for s in self.net.switches:
            s.cmd(f"ovs-vsctl set-controller {s.name} tcp:{CTL_IP_C0}:6653")
            if s.name != "s1":
                s.cmd(f"ovs-vsctl -- --id=@ft create Flow_Table flow_limit={self.cfg['table_limit']} "
                      f"overflow_policy=refuse -- set Bridge {s.name} flow_tables:0=@ft")
        t0 = time.time()
        while time.time() - t0 < 40:
            out = sh("ovs-vsctl --bare --columns=is_connected find controller").stdout.split()
            if out and all(x == "true" for x in out):
                return True
            time.sleep(1)
        raise RuntimeError("switches did not connect to the controller")

    def pin(self):
        try:
            ncpu = os.cpu_count() or 1
            if ncpu >= 2:
                os.sched_setaffinity(0, set(range(1, ncpu)))
                pid = sh("pidof ovs-vswitchd").stdout.split()
                for p in pid:
                    sh(f"taskset -a -p -c {','.join(str(i) for i in range(1, ncpu))} {p}")
        except Exception:
            pass

    # ---------- topology truth ----------
    def write_topology(self):
        info = {}
        for hn in [f"h{i}" for i in range(1, self.cfg["n_hosts"] + 1)]:
            i = self.host_info(hn)
            leaf = self.net.get(self.host_leaf[hn])
            peer = self.net.get(hn).defaultIntf().link
            sw_intf = peer.intf2 if peer.intf1.node.name == hn else peer.intf1
            port = int(sh(f"ovs-vsctl get Interface {sw_intf.name} ofport").stdout.strip() or -1)
            role = ("attacker" if hn in self.attackers else "dhcp" if hn == self.dhcp_srv else
                    "probe" if hn == self.probe_host else "echo" if hn == self.echo else
                    "static" if hn in self.static_hosts else "benign")
            info[hn] = {**i, "role": role, "dpid": int(leaf.dpid, 16), "port": port,
                        "sw_intf": sw_intf.name, "leaf": leaf.name}
        self.topo = info
        json.dump(info, open(os.path.join(self.dir, "topology.json"), "w"), indent=1)

    # ---------- traffic ----------
    def popen(self, host, args, name):
        log = open(os.path.join(self.dir, f"{name}.log"), "w")
        self.files.append(log)
        p = self.net.get(host).popen([PY, *args], stdout=log, stderr=subprocess.STDOUT)
        self.procs.append(p)
        return p

    def start_services(self):
        c = self.cfg
        total = c["warmup_s"] + c["attack_s"] + c["cooldown_s"] + 10
        peers = [self.topo[h]["ip"] for h in self.benign + [self.echo]]
        pj = os.path.join(self.dir, "peers.json")
        json.dump(peers, open(pj, "w"))
        leases = {self.topo[h]["mac"]: self.topo[h]["ip"] for h in self.topo
                  if h not in self.static_hosts and h != self.dhcp_srv}
        lj = os.path.join(self.dir, "leases.json")
        json.dump(leases, open(lj, "w"))
        sip = self.topo[self.dhcp_srv]
        self.popen(self.dhcp_srv, [SVC, "dhcp-srv", "--leases", lj, "--iface", sip["intf"], "--mac", sip["mac"],
                                   "--ip", sip["ip"], "--duration", str(total)], "dhcp_server")
        time.sleep(2)
        for i, h in enumerate(h for h in self.topo if h in leases_hosts(leases, self.topo)):
            t = self.topo[h]
            self.net.get(h).cmd(f"{PY} {SVC} dhcp-cli --iface {t['intf']} --mac {t['mac']} --ip {t['ip']} "
                                f"--server {sip['ip']} &")
            time.sleep(0.03)
        self.dhcp_clients = {h: self.topo[h] for h in leases_hosts(leases, self.topo)}
        for i, h in enumerate(self.benign + [self.echo]):
            self.popen(h, [SVC, "benign", "--peers", pj, "--flows-per-s", str(c["flows_per_s"]),
                           "--duration", str(total), "--seed", str(c["seed"] * 1000 + i)], f"benign_{h}")

    def start_probe(self):
        c = self.cfg
        self.probe_t0 = time.time()
        self.popen(self.probe_host, [SVC, "probe", "--dst", self.topo[self.echo]["ip"],
                                     "--interval", str(c["probe_interval"]),
                                     "--duration", str(c["warmup_s"] + c["attack_s"] + c["cooldown_s"]),
                                     "--seed", str(c["seed"]), "--out", os.path.join(self.dir, "probe.csv")],
                   "probe")

    def start_attack(self):
        c = self.cfg
        targets = [{"mac": self.topo[h]["mac"], "ip": self.topo[h]["ip"]} for h in self.benign + [self.echo]]
        tj = os.path.join(self.dir, "targets.json")
        json.dump(targets, open(tj, "w"))
        k = len(self.attackers)
        self.attack_files = []
        dur = c["attack_s"]
        for i, h in enumerate(self.attackers):
            t = self.topo[h]
            out = os.path.join(self.dir, f"attack_{h}.json")
            self.attack_files.append(out)
            args = [ATK, "--tier", c["tier"], "--base-tier", c["base_tier"], "--rate", str(c["rate"] / k),
                    "--pattern", c["pattern"], "--fields", c["fields"], "--duration", str(dur),
                    "--seed", str(c["seed"] * 100 + i), "--iface", t["intf"], "--mac", t["mac"],
                    "--ip", t["ip"], "--targets", tj, "--idle", str(c["idle_timeout"]),
                    "--epochs", str(c["epochs"]), "--epoch-s", str(c["epoch_s"]),
                    "--canary-dst", self.topo[self.echo]["ip"], "--ramp-s", str(c["ramp_s"]),
                    "--out", out]
            self.popen(h, args, f"attack_{h}")

    # ---------- churn ----------
    def churn_loop(self):
        c = self.cfg
        lam = c["churn_per_hour"] / 3600.0
        if lam <= 0:
            return
        leaves = ["s2", "s3", "s4", "s5"]
        cur = dict(self.host_leaf)
        while not self.stop_churn.is_set():
            if self.stop_churn.wait(self.rng.expovariate(lam)):
                break
            hn = self.rng.choice(self.benign)
            kind = self.rng.choices(["flap", "leave_join", "move_portdown", "move_nodown"], [.35, .25, .2, .2])[0]
            intf = self.topo[hn]["sw_intf"]
            ev = {"ts": time.time(), "type": kind, "host": hn, "from": cur[hn]}
            try:
                if kind == "flap":
                    sh(f"ip link set {intf} down"); time.sleep(0.5); sh(f"ip link set {intf} up")
                elif kind == "leave_join":
                    sh(f"ip link set {intf} down"); time.sleep(min(8, self.rng.uniform(3, 8))); sh(f"ip link set {intf} up")
                    if hn not in self.static_hosts:
                        t = self.topo[hn]
                        self.net.get(hn).cmd(f"{PY} {SVC} dhcp-cli --iface {t['intf']} --mac {t['mac']} "
                                             f"--ip {t['ip']} --server {self.topo[self.dhcp_srv]['ip']} &")
                else:
                    new = self.rng.choice([s for s in leaves if s != cur[hn]])
                    if kind == "move_portdown":
                        sh(f"ip link set {intf} down"); time.sleep(0.3)
                    sh(f"ovs-vsctl --if-exists del-port {cur[hn]} {intf}")
                    sh(f"ovs-vsctl add-port {new} {intf}")
                    sh(f"ip link set {intf} up")
                    cur[hn] = new
                    ev["to"] = new
            except Exception as ex:  # churn must never kill the run
                ev["error"] = str(ex)
            self.churn_log.append(ev)

    # ---------- orchestration ----------
    def go(self):
        c = self.cfg
        setLogLevel("warning")
        meta = {"cfg": c, "t_wall_start": time.time()}
        try:
            self.build()
            self.roles()
            self.pin()
            self.start_controller()
            self.connect_switches()
            time.sleep(2)
            self.write_topology()
            self.start_services()
            self.start_probe()
            ch = threading.Thread(target=self.churn_loop, daemon=True)
            ch.start()
            time.sleep(c["warmup_s"])
            meta["t_attack_start"] = time.time()
            tx0, rx0 = sysfs("ctl0", "tx_bytes"), sysfs("ctl0", "rx_bytes")
            if c["tier"] != "none":
                self.start_attack()
            dur = c["attack_s"]
            time.sleep(dur)
            meta["t_attack_end"] = time.time()
            tx1, rx1 = sysfs("ctl0", "tx_bytes"), sysfs("ctl0", "rx_bytes")
            meta["ctl_tx_bps"] = (tx1 - tx0) * 8 / max(1e-6, dur)   # root -> controller direction
            meta["ctl_rx_bps"] = (rx1 - rx0) * 8 / max(1e-6, dur)
            meta["tc_stats"] = sh("tc -s qdisc show dev ctl0").stdout
            time.sleep(c["cooldown_s"])
            meta["ovs_flows"] = {s.name: len(sh(f"ovs-ofctl -O OpenFlow13 dump-flows {s.name}").stdout.splitlines())
                                 for s in self.net.switches}
        finally:
            self.stop_churn.set()
            self.teardown()
            meta["t_wall_end"] = time.time()
            meta["churn"] = self.churn_log
            json.dump(meta, open(os.path.join(self.dir, "meta.json"), "w"), indent=1, default=str)
        return meta

    def teardown(self):
        try:
            if getattr(self, "ctrl_proc", None):
                self.ctrl_proc.send_signal(signal.SIGTERM)
                time.sleep(2)
        except Exception:
            pass
        for p in self.procs:
            try:
                p.terminate()
            except Exception:
                pass
        for h in getattr(self, "net", None).hosts if getattr(self, "net", None) else []:
            try:
                h.cmd("pkill -f services.py; pkill -f attack.py")
                break
            except Exception:
                pass
        try:
            self.net.stop()
        except Exception:
            pass
        for f in self.files:
            try:
                f.close()
            except Exception:
                pass


def leases_hosts(leases, topo):
    macs = set(leases)
    return [h for h in topo if topo[h]["mac"] in macs]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    a = ap.parse_args()
    cfg = json.load(open(a.config))
    r = Run(cfg)
    meta = r.go()
    print(json.dumps({k: meta[k] for k in ("t_attack_start", "t_attack_end", "ctl_tx_bps", "ctl_rx_bps")
                      if k in meta}))


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.exit("run as root")
    main()
