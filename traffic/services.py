"""Small per-host services, run inside Mininet host namespaces.

  echo      UDP echo server on port 9000 (every benign host and the echo target)
  benign    Poisson new-flow generator towards random peers (plus an echo server)
  dhcp-srv  minimal DHCP server: answers REQUEST with ACK (yiaddr from a static map)
  dhcp-cli  sends one DHCP REQUEST from this host's real MAC/IP
  probe     benign probe host: new 5-tuple every interval, time the echo reply

DHCP is a two-message exchange (REQUEST, ACK). That is a simplification of the
four-message DORA; the controller only needs the ACK to build a strong binding.
"""
import argparse
import json
import random
import select
import socket
import sys
import threading
import time

ECHO_PORT = 9000


def echo_server(stop):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", ECHO_PORT))
    s.settimeout(0.5)
    while not stop.is_set():
        try:
            data, addr = s.recvfrom(2048)
            s.sendto(data, addr)
        except socket.timeout:
            pass


def benign(args):
    stop = threading.Event()
    threading.Thread(target=echo_server, args=(stop,), daemon=True).start()
    rng = random.Random(args.seed)
    peers = json.load(open(args.peers))
    t_end = time.time() + args.duration
    sent = 0
    while time.time() < t_end:
        time.sleep(rng.expovariate(args.flows_per_s))
        dst = rng.choice(peers)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind(("", rng.randint(20000, 60000)))
            s.settimeout(0.3)
            for _ in range(rng.choice([1, 2, 3, 5, 8])):
                s.sendto(b"x" * rng.choice([64, 256, 512]), (dst, ECHO_PORT))
                try:
                    s.recvfrom(2048)
                except socket.timeout:
                    pass
                sent += 1
        finally:
            s.close()
    stop.set()


def probe(args):
    rng = random.Random(args.seed)
    t_end = time.time() + args.duration
    out = open(args.out, "w")
    out.write("ts,rtt_ms\n")
    while time.time() < t_end:
        t0 = time.time()
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind(("", rng.randint(20000, 60000)))
            ts = time.perf_counter()
            s.sendto(b"probe", (args.dst, ECHO_PORT))
            r, _, _ = select.select([s], [], [], args.timeout)
            rtt = (time.perf_counter() - ts) * 1000.0 if r else -1.0
            out.write(f"{t0:.3f},{rtt:.3f}\n")
        except OSError:
            out.write(f"{t0:.3f},-1\n")
        finally:
            s.close()
        out.flush()
        time.sleep(max(0.0, args.interval - (time.time() - t0)))
    out.close()


def _dhcp_pkt(op, mac, ip, server_ip, xid, ack, chaddr=None):
    from scapy.all import BOOTP, DHCP, IP, UDP, Ether
    from scapy.utils import mac2str
    # `mac` is who this frame is from at L2 (the client for a REQUEST, the
    # server for an ACK). `chaddr` is the BOOTP payload field identifying the
    # requesting CLIENT, which for an ACK is a different host than the L2
    # sender and must be passed explicitly -- conflating the two silently
    # stamps every ACK's chaddr with the server's own MAC instead of the
    # client's, corrupting any identity-binding mechanism that trusts chaddr
    # (as the controller's Check A does) for every single lease.
    chaddr = mac if chaddr is None else chaddr
    if not ack:
        return (Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / IP(src="0.0.0.0", dst="255.255.255.255") /
                UDP(sport=68, dport=67) / BOOTP(chaddr=mac2str(chaddr), xid=xid) /
                DHCP(options=[("message-type", "request"), "end"]))
    return (Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / IP(src=server_ip, dst="255.255.255.255") /
            UDP(sport=67, dport=68) / BOOTP(op=2, yiaddr=ip, siaddr=server_ip, chaddr=mac2str(chaddr), xid=xid) /
            DHCP(options=[("message-type", "ack"), ("server_id", server_ip), "end"]))


def dhcp_server(args):
    from scapy.all import conf, sniff
    from scapy.layers.dhcp import BOOTP, DHCP
    leases = json.load(open(args.leases))   # mac -> ip
    sock = conf.L2socket(iface=args.iface)

    def handle(p):
        if p.haslayer(DHCP) and p.haslayer(BOOTP) and p[BOOTP].op == 1:
            from scapy.utils import str2mac
            mac = str2mac(p[BOOTP].chaddr[:6])
            if mac in leases:
                sock.send(_dhcp_pkt(2, args.mac, leases[mac], args.ip, p[BOOTP].xid, True, chaddr=mac))
    sniff(iface=args.iface, filter="udp and dst port 67", prn=handle, store=False,
          timeout=args.duration)


def dhcp_client(args):
    from scapy.all import conf
    sock = conf.L2socket(iface=args.iface)
    sock.send(_dhcp_pkt(1, args.mac, args.ip, args.server, random.getrandbits(32), False))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd")
    ap.add_argument("--peers")
    ap.add_argument("--flows-per-s", type=float, default=0.2)
    ap.add_argument("--duration", type=float, default=60)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--dst")
    ap.add_argument("--interval", type=float, default=0.1)
    ap.add_argument("--timeout", type=float, default=1.0)
    ap.add_argument("--out")
    ap.add_argument("--leases")
    ap.add_argument("--iface")
    ap.add_argument("--mac")
    ap.add_argument("--ip")
    ap.add_argument("--server")
    a = ap.parse_args()
    {"benign": benign, "probe": probe, "dhcp-srv": dhcp_server, "dhcp-cli": dhcp_client}[a.cmd](a)
