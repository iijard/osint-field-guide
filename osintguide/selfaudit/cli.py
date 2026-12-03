"""`osint-guide self-audit`: the only command that makes network requests."""
from __future__ import annotations

import datetime
import os
import sys

from .. import __version__
from . import diff as diffmod
from . import engine, gates, report
from .findings import SEVERITIES
from .findings import SourceResult
from .net import Transport
from .sources import ct as ct_source
from .sources import dns as dns_source
from .sources import github as github_source
from .sources import githubcode as githubcode_source
from .sources import gravatar as gravatar_source
from .sources import hibp as hibp_source
from .sources import hibp_domain as hibp_domain_source
from .sources import rdap as rdap_source
from .sources import shodan as shodan_source

DEFAULT_OUT = "osint-self-audit"
ALL_SOURCES = [dns_source, ct_source, rdap_source, shodan_source, hibp_domain_source, githubcode_source]
PERSON_SOURCES = [hibp_source, gravatar_source, github_source]


def _common(p, sources, keys_help):
    p.add_argument("--run", action="store_true", help="actually make the requests (without it, only the plan is printed)")
    p.add_argument("--skip", action="append", default=[], choices=[s.ID for s in sources], metavar="SOURCE",
                   help="leave a source out (repeatable): %s. %s" % (", ".join(s.ID for s in sources), keys_help))
    p.add_argument("--out", default=DEFAULT_OUT, help="folder for the Markdown and JSON report (default: %(default)s)")
    p.add_argument("--html", action="store_true", help="also write a self-contained HTML page (no scripts, no outside requests)")
    p.add_argument("--fail-on", choices=["high", "medium", "low"], metavar="SEVERITY",
                   help="exit with status 1 if any finding is at or above this severity (for scheduled runs)")
    p.add_argument("--fail-on-incomplete", action="store_true",
                   help="exit with status 1 if any source ended in error or partial (a source that did not fully run is not a clean result)")


def add_parser(sub):
    sa = sub.add_parser("self-audit", help="check what public sources show about your own details or domain (makes network requests)")
    mode = sa.add_subparsers(dest="sa_mode", required=True)

    o = mode.add_parser("org", help="organization mode: needs a domain you own or may assess")
    o.add_argument("domain")
    _common(o, ALL_SOURCES, "Keys come from the environment: CERTSPOTTER_API_TOKEN, SHODAN_API_KEY, HIBP_API_KEY")
    o.add_argument("--github-org", metavar="NAME", help="limit the GitHub code-search links to this GitHub organization (the tool makes no GitHub request)")
    o.add_argument("--dkim-selector", action="append", default=[], metavar="NAME", help="also check this DKIM selector (repeatable)")
    o.add_argument("--verify-token", metavar="TOKEN", help="unattended runs: token published in the TXT record _osint-guide.<domain> (or env OSINT_GUIDE_VERIFY_TOKEN)")
    o.add_argument("--no-redact", action="store_true", help="do not mask emails, tokens and IPs (interactive runs only)")
    o.set_defaults(fn=cmd_org)

    d = mode.add_parser("diff", help="compare two saved JSON reports of the same target (offline, makes no request)")
    d.add_argument("old", help="the earlier report (.json)")
    d.add_argument("new", help="the later report (.json)")
    d.add_argument("--fail-on-new", choices=["high", "medium", "low"], metavar="SEVERITY", help="exit with status 1 if a new finding is at or above this severity")
    d.set_defaults(fn=cmd_diff)

    p = mode.add_parser("person", help="person mode: checks only YOUR OWN email address and GitHub username")
    p.add_argument("--email", required=True, help="your own email address (one per run)")
    p.add_argument("--username", help="your own GitHub username (optional, one per run)")
    _common(p, PERSON_SOURCES, "The Have I Been Pwned key comes from the environment: HIBP_API_KEY")
    p.add_argument("--no-redact", action="store_true", help="do not mask emails and tokens in the report")
    p.set_defaults(fn=cmd_person)
    return sa


def _finish(args, conf, transport, sources, all_sources, options, out, mode):
    skip = set(args.skip)
    left_out = [SourceResult(s.ID, "skipped", "left out with --skip") for s in all_sources if s.ID in skip]
    results = engine.run_audit(conf, transport, [s for s in sources if s.ID not in skip], options) + left_out
    when = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%MZ")
    rep = report.build_report(mode, conf.target, conf.method, results, transport.log, __version__, when, redact=not args.no_redact)
    written = report.write_report(rep, args.out, html_page=getattr(args, "html", False), name_key=conf.target)
    counts = {}
    for f in rep["findings"]:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    out("Done: %s" % (", ".join("%d %s" % (counts[k], k) for k in ("high", "medium", "low", "info") if k in counts) or "no findings"))
    for s in rep["sources"]:
        if s["status"] != "ok":
            out("Source %s: %s %s" % (s["id"], s["status"], s["reason"]))
    out("Report: " + "\n        ".join(str(p) for p in written))
    rc = 0
    fail_on = getattr(args, "fail_on", None)
    if fail_on and any(f["severity"] in SEVERITIES and SEVERITIES.index(f["severity"]) <= SEVERITIES.index(fail_on) for f in rep["findings"]):
        out("Failing: a finding is at or above %s (--fail-on)." % fail_on)
        rc = 1
    if getattr(args, "fail_on_incomplete", False) and any(s["status"] in ("error", "partial") for s in rep["sources"]):
        out("Failing: a source did not fully run (--fail-on-incomplete).")
        rc = 1
    return rc


def cmd_diff(args, sections=None, tools=None, out=print):
    try:
        old, new = diffmod.load(args.old), diffmod.load(args.new)
        res = diffmod.compare(old, new)
    except diffmod.DiffError as e:
        print("osint-guide self-audit: %s" % e, file=sys.stderr)
        return 2
    for line in diffmod.render(old, new, res):
        out(line)
    if args.fail_on_new and diffmod.worst_new(res, args.fail_on_new):
        out("")
        out("Failing: a new finding is at or above %s (--fail-on-new)." % args.fail_on_new)
        return 1
    return 0


def cmd_org(args, sections=None, tools=None, input_fn=None, is_tty=None, transport=None, out=print):
    err = lambda m: print("osint-guide self-audit: %s" % m, file=sys.stderr)  # noqa: E731
    try:
        domain = gates.normalize_domain(args.domain)
    except gates.GateError as e:
        err(e)
        return 2
    skip = set(args.skip)
    sources = [s for s in ALL_SOURCES if s.ID not in skip]
    try:
        github_org = gates.normalize_username(args.github_org) if getattr(args, "github_org", None) else None
    except gates.GateError:
        err("not a valid GitHub organization name")
        return 2
    options = {
        "github_org": github_org,
        "hibp_key": os.environ.get("HIBP_API_KEY") or None,
        "include_accounts": bool(args.no_redact),  # staff addresses from the HIBP domain search appear only with --no-redact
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
    return _finish(args, conf, transport, sources, ALL_SOURCES, options, out, "org")


def cmd_person(args, sections=None, tools=None, input_fn=None, is_tty=None, transport=None, out=print):
    err = lambda m: print("osint-guide self-audit: %s" % m, file=sys.stderr)  # noqa: E731
    try:
        email = gates.normalize_email(args.email)
        username = gates.normalize_username(args.username) if args.username else None
    except gates.GateError as e:
        err(e)
        return 2
    skip = set(args.skip)
    sources = [s for s in PERSON_SOURCES if s.ID not in skip]
    options = {"hibp_key": os.environ.get("HIBP_API_KEY") or None, "username": username}

    if not args.run:
        out("Plan for your own details (nothing has been sent; add --run to go ahead).")
        out("Gate: you will see a permission notice, confirm the details are your own, and retype the email address. There is no unattended mode.")
        out("It checks one email address and at most one username. It does not search by name, phone number or address.")
        out("It will make these requests and no others:")
        for s in sources:
            for line in s.plan(email, options):
                out("  " + line)
        out("It stores nothing except the report files in %s/." % args.out)
        return 0

    transport = transport or Transport()
    try:
        tty = (sys.stdin.isatty() and sys.stdout.isatty()) if is_tty is None else is_tty  # the notice shows the address: no redirected output
        conf = gates.confirm_person_interactive(email, username, input_fn or input, tty, out)
    except gates.GateError as e:
        err(e)
        return 2
    return _finish(args, conf, transport, sources, PERSON_SOURCES, options, out, "person")
