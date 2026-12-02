"""`osint-guide self-audit`: the only command that makes network requests."""
from __future__ import annotations

import datetime
import os
import sys

from .. import __version__
from . import engine, gates, report
from .findings import SourceResult
from .net import Transport
from .sources import ct as ct_source
from .sources import dns as dns_source
from .sources import rdap as rdap_source
from .sources import shodan as shodan_source

DEFAULT_OUT = "osint-self-audit"
ALL_SOURCES = [dns_source, ct_source, rdap_source, shodan_source]


def add_parser(sub):
    sa = sub.add_parser("self-audit", help="check what public sources show about your own domain (makes network requests)")
    mode = sa.add_subparsers(dest="sa_mode", required=True)
    o = mode.add_parser("org", help="organization mode: needs a domain you own or may assess")
    o.add_argument("domain")
    o.add_argument("--run", action="store_true", help="actually make the requests (without it, only the plan is printed)")
    o.add_argument("--dkim-selector", action="append", default=[], metavar="NAME", help="also check this DKIM selector (repeatable)")
    o.add_argument("--skip", action="append", default=[], choices=[s.ID for s in ALL_SOURCES], metavar="SOURCE",
                   help="leave a source out (repeatable): %s. Keys come from the environment: CERTSPOTTER_API_TOKEN, SHODAN_API_KEY" % ", ".join(s.ID for s in ALL_SOURCES))
    o.add_argument("--verify-token", metavar="TOKEN", help="unattended runs: token published in the TXT record _osint-guide.<domain> (or env OSINT_GUIDE_VERIFY_TOKEN)")
    o.add_argument("--out", default=DEFAULT_OUT, help="folder for the Markdown and JSON report (default: %(default)s)")
    o.add_argument("--html", action="store_true", help="also write a self-contained HTML page (no scripts, no outside requests)")
    o.add_argument("--no-redact", action="store_true", help="do not mask emails, tokens and IPs (interactive runs only)")
    o.set_defaults(fn=cmd_org)
    return sa


def cmd_org(args, sections=None, tools=None, input_fn=None, is_tty=None, transport=None, out=print):
    err = lambda m: print("osint-guide self-audit: %s" % m, file=sys.stderr)  # noqa: E731
    try:
        domain = gates.normalize_domain(args.domain)
    except gates.GateError as e:
        err(e)
        return 2
    skip = set(args.skip)
    sources = [s for s in ALL_SOURCES if s.ID not in skip]
    left_out = [SourceResult(s.ID, "skipped", "left out with --skip") for s in ALL_SOURCES if s.ID in skip]
    options = {
        "dkim_selectors": [s.strip().lower() for s in args.dkim_selector if s.strip()],
        "now": datetime.datetime.now(datetime.timezone.utc),
        "certspotter_token": os.environ.get("CERTSPOTTER_API_TOKEN") or None,
        "shodan_key": os.environ.get("SHODAN_API_KEY") or None,
    }
    token = args.verify_token or os.environ.get("OSINT_GUIDE_VERIFY_TOKEN")

    if not args.run:
        out("Plan for %s (nothing has been sent; add --run to go ahead)." % domain)
        out("Gate: " + ("DNS TXT %s.%s must hold the verification token" % (gates.TXT_LABEL, domain) if token else "you will see a permission notice and retype the domain"))
        out("It will make these requests and no others (DNS goes through your system resolver). Third parties will see the name %s:" % domain)
        for s in sources:
            for line in s.plan(domain, options):
                out("  " + line)
        out("It does not connect to %s itself and stores nothing except the report files in %s/." % (domain, args.out))
        return 0

    transport = transport or Transport()
    try:
        if token:
            conf = gates.confirm_org_dns(domain, token, transport)
        else:
            conf = gates.confirm_org_interactive(domain, input_fn or input, sys.stdin.isatty() if is_tty is None else is_tty, out)
    except gates.GateError as e:
        err(e)
        return 2
    if args.no_redact and conf.method != "retype":
        err("--no-redact is only allowed on interactive runs")
        return 2

    results = engine.run_audit(conf, transport, sources, options) + left_out
    when = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%MZ")
    rep = report.build_report("org", conf.target, conf.method, results, transport.log, __version__, when, redact=not args.no_redact)
    written = report.write_report(rep, args.out, html_page=getattr(args, "html", False))
    counts = {}
    for f in rep["findings"]:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    out("Done: %s" % (", ".join("%d %s" % (counts[k], k) for k in ("high", "medium", "low", "info") if k in counts) or "no findings"))
    for s in rep["sources"]:
        if s["status"] != "ok":
            out("Source %s: %s %s" % (s["id"], s["status"], s["reason"]))
    out("Report: " + "\n        ".join(str(p) for p in written))
    return 0
