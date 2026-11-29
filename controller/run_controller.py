"""Launcher for the IDGuard app. os-ken 5.x ships no `osken-manager` command, so this
replicates what Ryu's manager does: parse options, load the app, run its services."""
import argparse
import sys

from os_ken.lib import hub

hub.patch(thread=False)

from os_ken import cfg, flags, log, utils            # noqa: E402,F401
from os_ken.base import app_manager                  # noqa: E402
from os_ken.controller import controller             # noqa: E402,F401  (registers ofp options)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", default="6653")
    ap.add_argument("app")
    a = ap.parse_args()
    cfg.CONF(args=["--ofp-listen-host", a.host, "--ofp-tcp-listen-port", a.port],
