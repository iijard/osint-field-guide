"""Permission gates. The engine refuses to run without a Confirmation made here.

Organization mode needs one of:
  * interactive: the permission notice is shown and the user retypes the domain exactly;
  * unattended (for example a scheduled run): the domain publishes a TXT record at
    _osint-guide.<domain> holding `osint-guide-verify=<token>`. The record is the owner's consent.
There is no flag or environment variable that skips both.

Person mode has one interactive gate only. Nothing can prove that an email address is yours, so you attest that
it is, and retype it. Each run checks one email address and at most one username, and never a name, phone number
or street address.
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


NOTICE_PERSON = """PERMISSION NOTICE
You are about to look up what public sources show about YOUR OWN details:
  email address: {email}
  username:      {username}
Do this only for details that belong to you. This tool does not check other people, and it has no way to search
by name, phone number or street address.
What the third parties see:
  haveibeenpwned.com (only if HIBP_API_KEY is set)  your email address
  api.gravatar.com                                  a one-way hash of your email address
  api.github.com                                    your email address and your GitHub username
Looking up someone else's details may break the law, a contract or their trust.
"""


class GateError(Exception):
    pass


class Confirmation:
    """Proof that a gate was passed. Only this module can make one."""

    __slots__ = ("_mode", "_target", "_method", "_details")

    def __init__(self, mode, target, method, details=None, _key=None):
        if _key is not _MINT:
            raise GateError("a Confirmation can only be created by passing a gate")
        object.__setattr__(self, "_mode", mode)
        object.__setattr__(self, "_target", target)
        object.__setattr__(self, "_method", method)
        object.__setattr__(self, "_details", tuple(sorted((details or {}).items())))

    def __setattr__(self, name, value):
        raise GateError("a Confirmation cannot be changed")

    mode = property(lambda self: self._mode)
    target = property(lambda self: self._target)
    method = property(lambda self: self._method)
    details = property(lambda self: dict(self._details))  # a copy: the stored values cannot be changed through it


_LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")


def _clean(text):
    """Reject anything with whitespace or control characters inside (a trailing newline would slip past `$`)."""
    t = (text or "").strip()
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in t):
        raise GateError("not valid: it contains spaces or control characters")
    return t


def normalize_domain(text: str) -> str:
    """Return a clean lowercase ASCII domain or raise GateError. Rejects URLs, IPs, wildcards, single labels."""
    d = _clean(text).lower().rstrip(".")
    if not d or "/" in d or ":" in d or "@" in d or " " in d or "*" in d:
        raise GateError("give a bare domain name such as example.com")
    try:
        d = d.encode("idna").decode("ascii")
    except UnicodeError:
        raise GateError("not a valid domain name")
    labels = d.split(".")
    if len(labels) < 2 or len(d) > 253 or not all(_LABEL.fullmatch(x) for x in labels):
        raise GateError("not a valid domain name")
    if labels[-1].isdigit():
        raise GateError("IP addresses are not accepted; give a domain name")
    return d


def confirm_org_interactive(domain, input_fn, is_tty, out_fn=print):
    domain = normalize_domain(domain)
    if not is_tty:
        raise GateError("not an interactive terminal: use a DNS TXT verification for unattended runs")
    out_fn(NOTICE.format(domain=domain))
    try:
        typed = input_fn("Retype the domain to confirm: ")
    except EOFError:
        raise GateError("cancelled; nothing was run")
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


_LOCAL = re.compile(r"[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}")
_USER = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,38})", re.I | re.ASCII)


def normalize_email(text: str) -> str:
    """One plain email address. Rejects lists, display names, quotes and anything with spaces."""
    e = _clean(text).lower()
    if not e or any(c in e for c in " ,;<>()[]\\\"") or e.count("@") != 1:
        raise GateError("give exactly one email address, such as you@example.com")
    local, dom = e.split("@")
    if not _LOCAL.fullmatch(local) or local.startswith(".") or local.endswith(".") or ".." in local:
        raise GateError("not a valid email address")
    try:
        dom = normalize_domain(dom)
    except GateError:
        raise GateError("not a valid email address")
    return "%s@%s" % (local, dom)


def normalize_username(text: str) -> str:
    """A GitHub username: letters, digits and single hyphens, up to 39 characters."""
    u = _clean(text)
    if not _USER.fullmatch(u) or "--" in u or u.endswith("-"):
        raise GateError("not a valid GitHub username")
    return u


def confirm_person_interactive(email, username, input_fn, is_tty, out_fn=print):
    """Attest that the details are your own, then retype the email address."""
    email = normalize_email(email)
    username = normalize_username(username) if username else None
    if not is_tty:
        raise GateError("not an interactive terminal: person mode cannot run unattended")
    out_fn(NOTICE_PERSON.format(email=email, username=username or "(none)"))
    try:
        if (input_fn('Type "yes" if these details are your own: ') or "").strip().lower() != "yes":
            raise GateError("not confirmed; nothing was run")
        try:
            same = normalize_email(input_fn("Retype your email address to confirm: ")) == email
        except GateError:
            same = False
    except EOFError:
        raise GateError("cancelled; nothing was run")
    if not same:
        raise GateError("the address you typed does not match; nothing was run")
    return Confirmation("person", email, "attest+retype", {"username": username}, _key=_MINT)
