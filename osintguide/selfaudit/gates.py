"""Permission gates. The engine refuses to run without a Confirmation made here.

Organization mode needs one of:
  * interactive: the permission notice is shown and the user retypes the domain exactly;
  * unattended (for example a scheduled run): the domain publishes a TXT record at
    _osint-guide.<domain> holding `osint-guide-verify=<token>`. The record is the owner's consent.
There is no flag or environment variable that skips both.
"""
from __future__ import annotations

import re

_MINT = object()
TXT_LABEL = "_osint-guide"
MIN_TOKEN = 16

NOTICE = """\
PERMISSION NOTICE
You are about to check what public sources show about the domain {domain}.
Do this only for a domain you own, or one you have written permission to assess.
The audit reads public data only (DNS records and public indexes). It does not connect to the
servers of {domain}, scan ports, log in anywhere or look up individual people.
Checking a domain you have no right to assess may break the law or a contract.
"""


class GateError(Exception):
    pass


class Confirmation:
    """Proof that a gate was passed. Only this module can make one."""

    __slots__ = ("_mode", "_target", "_method")

    def __init__(self, mode, target, method, _key=None):
        if _key is not _MINT:
            raise GateError("a Confirmation can only be created by passing a gate")
        object.__setattr__(self, "_mode", mode)
        object.__setattr__(self, "_target", target)
        object.__setattr__(self, "_method", method)

    def __setattr__(self, name, value):
        raise GateError("a Confirmation cannot be changed")

    mode = property(lambda self: self._mode)
    target = property(lambda self: self._target)
    method = property(lambda self: self._method)


_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def normalize_domain(text: str) -> str:
    """Return a clean lowercase ASCII domain or raise GateError. Rejects URLs, IPs, wildcards, single labels."""
    d = (text or "").strip().lower().rstrip(".")
    if not d or "/" in d or ":" in d or "@" in d or " " in d or "*" in d:
        raise GateError("give a bare domain name such as example.com")
    try:
        d = d.encode("idna").decode("ascii")
    except UnicodeError:
        raise GateError("not a valid domain name")
    labels = d.split(".")
    if len(labels) < 2 or len(d) > 253 or not all(_LABEL.match(x) for x in labels):
        raise GateError("not a valid domain name")
    if labels[-1].isdigit():
        raise GateError("IP addresses are not accepted; give a domain name")
    return d


def confirm_org_interactive(domain, input_fn, is_tty, out_fn=print):
    domain = normalize_domain(domain)
    if not is_tty:
        raise GateError("not an interactive terminal: use a DNS TXT verification for unattended runs")
    out_fn(NOTICE.format(domain=domain))
    typed = input_fn("Retype the domain to confirm: ")
    try:
        same = normalize_domain(typed) == domain
    except GateError:
        same = False
    if not same:
        raise GateError("the domain you typed does not match; nothing was run")
    return Confirmation("org", domain, "retype", _key=_MINT)


def confirm_org_dns(domain, token, transport):
    """Unattended gate: the domain must publish the token itself."""
    domain = normalize_domain(domain)
    if not token or len(token) < MIN_TOKEN:
        raise GateError("the verification token must be at least %d characters" % MIN_TOKEN)
    ans = transport.dns("%s.%s" % (TXT_LABEL, domain), "TXT")
    want = "osint-guide-verify=%s" % token
    if ans.status != "ok" or not any(r.strip('"') == want for r in ans.records):
        raise GateError("no matching TXT record at %s.%s; nothing was run" % (TXT_LABEL, domain))
    return Confirmation("org", domain, "dns-txt", _key=_MINT)
