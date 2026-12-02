import os
#!/usr/bin/env python3
"""Two schematic figures: (1) the TP1 Mininet topology used for the real-testbed
battery (ground truth from topology.json), (2) the detector pipeline / check fusion
architecture. These are diagrams of the actual implemented system, not stock art."""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.lines import Line2D
import json, glob

plt.rcParams.update({"font.size": 9, "font.family": "serif"})
OUT = os.path.join(os.path.dirname(__file__), "figs")

# ---- Figure: topology, from real topology.json ground truth ----
topo = json.load(open(glob.glob(os.path.join(os.path.dirname(__file__), "..", "runs", "battery", "out_P3_T4fast", "topology.json"))[0]))
fig, ax = plt.subplots(figsize=(4.4, 3.0))
ax.set_xlim(0, 10); ax.set_ylim(0, 6); ax.axis("off")

core_xy = (5, 5)
leaf_xy = {2: (1.5, 3), 3: (4.0, 3), 4: (6.5, 3), 5: (9.0, 3)}
ax.add_patch(mpatches.FancyBboxPatch((core_xy[0]-0.5, core_xy[1]-0.3), 1.0, 0.6,
             boxstyle="round,pad=0.05", fc="#eeeeee", ec="black"))
ax.text(*core_xy, "s1\n(core)", ha="center", va="center", fontsize=7.5)

for dpid, xy in leaf_xy.items():
    ax.add_patch(mpatches.FancyBboxPatch((xy[0]-0.45, xy[1]-0.3), 0.9, 0.6,
                 boxstyle="round,pad=0.05", fc="#eeeeee", ec="black"))
    ax.text(*xy, f"s{dpid}", ha="center", va="center", fontsize=7.5)
    ax.plot([core_xy[0], xy[0]], [core_xy[1]-0.3, xy[1]+0.3], color="black", lw=1.1, zorder=1)
    ax.plot(xy[0], xy[1]+0.3, marker="|", color="#d62728", markersize=8)

ax.text(5, 5.7, "trunk link (ground-truth, excluded\nfrom all checks)", fontsize=6.3, ha="center", color="#d62728")

by_leaf = {}
for h, v in topo.items():
    by_leaf.setdefault(v["dpid"], []).append((h, v))

role_color = {"benign": "#1f77b4", "dhcp": "#2ca02c", "probe": "#ff7f0e",
              "echo": "#9467bd", "static": "#8c564b", "attacker": "#d62728"}
for dpid, hosts in by_leaf.items():
    xy = leaf_xy[dpid]
    n = len(hosts)
    for i, (h, v) in enumerate(sorted(hosts, key=lambda t: t[1]["port"])):
        hx = xy[0] - 0.9 + i * (1.8 / max(n - 1, 1))
        hy = 1.1
        c = role_color.get(v["role"], "#333333")
        ax.add_patch(mpatches.Circle((hx, hy), 0.17, fc=c, ec="black", lw=0.6, zorder=3))
        ax.plot([xy[0], hx], [xy[1]-0.3, hy+0.17], color="gray", lw=0.6, zorder=1)

handles = [Line2D([0], [0], marker='o', color='w', markerfacecolor=c, markeredgecolor="black", markersize=7, label=r)
           for r, c in role_color.items()]
ax.legend(handles=handles, loc="lower center", ncol=3, fontsize=6.3, bbox_to_anchor=(0.5, -0.08), frameon=False)
fig.tight_layout()
fig.savefig(f"{OUT}/fig_topology.pdf")
plt.close(fig)

# ---- Figure: detector pipeline / check fusion ----
fig, ax = plt.subplots(figsize=(7.0, 2.6))
ax.set_xlim(0, 14); ax.set_ylim(0, 5); ax.axis("off")

def box(x, y, w, h, text, fc="#f5f5f5", fontsize=7.6):
    ax.add_patch(mpatches.FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.06", fc=fc, ec="black", lw=0.9))
    ax.text(x + w/2, y + h/2, text, ha="center", va="center", fontsize=fontsize, linespacing=1.3)

box(0.2, 1.8, 1.9, 1.4, "Packet-In\n(OpenFlow 1.3)", fc="#e7f1fb")
checks = [("Check A\nidentity\n(DHCP/ARP\nbinding)", "#ff7f0e"),
          ("Check B\nlocation\n(port /\ntopology)", "#1f77b4"),
          ("Check C\npopulation\nbehavior\n(rate, burst)", "#9467bd"),
          ("Check D (new)\nper-host\nself-baseline\n(EWMA)", "#2ca02c")]
cx0 = 2.6
for i, (txt, c) in enumerate(checks):
    box(cx0 + i*2.25, 1.75, 2.0, 1.5, txt, fc="#f5f5f5")
for i in range(4):
    ax.annotate("", xy=(cx0 + i*2.25, 2.5), xytext=(2.1, 2.5),
                arrowprops=dict(arrowstyle="->", lw=0.6, color="gray", shrinkA=0, shrinkB=0,
                                connectionstyle=f"arc3,rad={(i-1.5)*0.08}"))
box(11.6, 1.8, 2.2, 1.4, "Fused score\n$S=\\sum w_i \\cdot$ check$_i$\nflag if $S \\geq \\tau$", fc="#fdecea")
for i in range(4):
    ax.annotate("", xy=(11.6, 2.5), xytext=(cx0 + i*2.25 + 2.0, 2.5),
                arrowprops=dict(arrowstyle="->", lw=0.6, color="gray",
                                connectionstyle=f"arc3,rad={(i-1.5)*0.08}"))
ax.text(7.2, 5.3, "P0: A only   P1: A+B   P2: A+B+C   P3: A+B+C+D", ha="center", fontsize=7.3, style="italic")
fig.tight_layout()
fig.savefig(f"{OUT}/fig_pipeline.pdf")
plt.close(fig)

print("done")
