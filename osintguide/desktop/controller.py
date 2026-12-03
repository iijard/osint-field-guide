"""The logic behind the window, free of any GUI code so it can be tested and used by the self-test.

It goes through the same gates and the same engine as the command line. The only inputs that unlock a run are
the words the person typed into the confirmation boxes; API keys are held in memory for the run and never written.
"""
from __future__ import annotations

import datetime
import os
from dataclasses import dataclass, field
from pathlib import Path

from .. import __version__
from ..selfaudit import engine, gates, report
from ..selfaudit.cli import ALL_SOURCES, PERSON_SOURCES
from ..selfaudit.findings import SourceResult
from ..selfaudit.net import Transport

DEFAULT_OUT = Path.home() / "osint-self-audit"
KEY_ENV = {"hibp_key": "HIBP_API_KEY", "shodan_key": "SHODAN_API_KEY", "certspotter_token": "CERTSPOTTER_API_TOKEN"}


@dataclass
class Outcome:
    ok: bool
    message: str
    counts: dict = field(default_factory=dict)
    sources: list = field(default_factory=list)  # (id, status, reason)
    files: list = field(default_factory=list)
    html: str = ""


def source_ids(mode):
    return [s.ID for s in (ALL_SOURCES if mode == "org" else PERSON_SOURCES)]


def notice(mode, target, username=None):
    """The same permission text the command line shows. Raises GateError for an invalid target."""
    if mode == "org":
        return gates.NOTICE.format(domain=gates.normalize_domain(target))
    return gates.NOTICE_PERSON.format(email=gates.normalize_email(target), username=gates.normalize_username(username) if username else "(none)")


def _key(keys, name):
    return (keys or {}).get(name) or os.environ.get(KEY_ENV[name]) or None


def run(mode, target, typed, *, username=None, attest="", skip=(), keys=None, out_dir=None, transport=None, html=True, now=None):
    """Run one audit. `typed` is what the person retyped; `attest` is what they typed for 'yes' (person mode)."""
    skip = set(skip)
    try:
        if mode == "org":
            conf = gates.confirm_org_interactive(target, lambda _: typed, True, lambda *_: None)
            sources, all_sources = ALL_SOURCES, ALL_SOURCES
            options = {
                "github_org": None, "hibp_key": _key(keys, "hibp_key"), "include_accounts": False, "dkim_selectors": [],
                "now": now or datetime.datetime.now(datetime.timezone.utc),
                "certspotter_token": _key(keys, "certspotter_token"), "shodan_key": _key(keys, "shodan_key"),
            }
        elif mode == "person":
            answers = iter([attest, typed])
            conf = gates.confirm_person_interactive(target, username or None, lambda _: next(answers), True, lambda *_: None)
            sources, all_sources = PERSON_SOURCES, PERSON_SOURCES
            options = {"hibp_key": _key(keys, "hibp_key"), "username": None}
        else:
            return Outcome(False, "unknown mode")
    except gates.GateError as e:
        return Outcome(False, str(e))

    transport = transport or Transport()
    left_out = [SourceResult(s.ID, "skipped", "left out") for s in all_sources if s.ID in skip]
    results = engine.run_audit(conf, transport, [s for s in sources if s.ID not in skip], options) + left_out
    when = (now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y-%m-%dT%H:%MZ")
    rep = report.build_report(mode, conf.target, conf.method, results, transport.log, __version__, when, redact=True)
    written = report.write_report(rep, out_dir or DEFAULT_OUT, html_page=html, name_key=conf.target)
    counts = {}
    for f in rep["findings"]:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    srcs = [(s["id"], s["status"], s["reason"]) for s in rep["sources"]]
    return Outcome(True, "Done", counts, srcs, [str(p) for p in written], str(written[2]) if len(written) > 2 else "")


def summary(o):
    if not o.ok:
        return o.message
    lines = ["Findings: " + (", ".join("%d %s" % (o.counts[k], k) for k in ("high", "medium", "low", "info") if k in o.counts) or "none")]
    for sid, status, reason in o.sources:
        if status != "ok":
            lines.append("Source %s: %s %s" % (sid, status, reason))
    lines.append("A source that did not run in full is not a clean result.") if any(s[1] in ("error", "partial") for s in o.sources) else None
    lines += ["Saved:"] + ["  " + f for f in o.files]
    return "\n".join(lines)
