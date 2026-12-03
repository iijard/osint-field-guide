"""Smoke test for a packaged build: imports everything, runs the gate and the engine offline, writes a report.

Runs with OSINT_GUIDE_GUI_SELFTEST=1 (or --selftest). It never touches the network: the transport is a stub.
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

from ..selfaudit.net import DnsAnswer
from . import controller


class OfflineTransport:
    log: list = []

    def __init__(self):
        self.log = []

    def dns(self, name, rdtype):
        self.log.append("dns %s %s" % (rdtype, name))
        return DnsAnswer("nodata")

    def http_get(self, url, headers=None):
        raise AssertionError("the self-test must not make HTTP requests")


def _need(ok, why):
    if not ok:
        raise AssertionError(why)


def run():
    with tempfile.TemporaryDirectory() as d:
        bad = controller.run("org", "example.com", "wrong.example", out_dir=d, transport=OfflineTransport(), skip=["ct", "rdap", "shodan", "hibp-domain", "github-code"])
        _need(not bad.ok, "the gate accepted a wrong retype")
        t = OfflineTransport()
        good = controller.run("org", "example.com", "example.com", out_dir=d, transport=t, skip=["ct", "rdap", "shodan", "hibp-domain", "github-code"])
        _need(good.ok and t.log, "the engine did not run")
        names = sorted(Path(f).suffix for f in good.files)
        _need(names == [".html", ".json", ".md"], names)
        _need(good.html and "<html" in Path(good.html).read_text(encoding="utf-8").lower(), "no HTML report")
    return "SELFTEST OK"


def _say(text, stream):
    """A windowed build has no console, so the result can also go to a file named in OSINT_GUIDE_GUI_SELFTEST_OUT."""
    print(text, file=stream)
    path = os.environ.get("OSINT_GUIDE_GUI_SELFTEST_OUT")
    if path:
        Path(path).write_text(text + chr(10), encoding="utf-8")


def main():
    try:
        _say(run(), sys.stdout)
        return 0
    except Exception as e:  # noqa: BLE001
        _say("SELFTEST FAILED: %s: %s" % (type(e).__name__, e), sys.stderr)
        return 1
