"""Have I Been Pwned domain search: which breaches contain addresses at your domain.

HIBP only answers for a domain that has been verified in your own HIBP dashboard with a Core or Pro key, so HIBP's
check is the proof that you control the domain. The answer lists the aliases (the part before @) of your staff's
addresses. By default the report shows COUNTS only: who is in which breach is personal data about your staff. The
addresses are written only when the run is interactive and uses --no-redact. HIBP's domain search also covers
breaches it treats as sensitive, so a breach's name is shown only when HIBP's public list says it is not sensitive;
if that list cannot be read, no breach is named at all.
"""
from __future__ import annotations

from urllib.parse import quote

from ..findings import Finding, SourceResult
from ..net import NetworkRefused
from ._util import failed
from .hibp import ATTRIBUTION, _severity, call

ID = "hibp-domain"
MODE = "org"
BREACH_LIST = "https://haveibeenpwned.com/api/v3/breaches"
MAX_ACCOUNTS = 200
_FIX = ("Have the affected people change their passwords, including anywhere they reused them, and require two-step sign-in. "
        "In your HIBP dashboard, turn on notifications for the domain so new breaches reach you.")


def plan(domain, options):
    if not options.get("hibp_key"):
        return ["(skipped: set HIBP_API_KEY to include the Have I Been Pwned domain search; it needs a Core or Pro key and a domain verified in your HIBP dashboard)"]
    return ["HTTPS haveibeenpwned.com /api/v3/breachedDomain/%s  (your key goes in a header)" % domain,
            "HTTPS haveibeenpwned.com /api/v3/breaches  (HIBP's public breach list, to rate each breach)"]


def _valid(data):
    return isinstance(data, dict) and data and all(isinstance(k, str) and isinstance(v, list) and v and all(isinstance(n, str) for n in v) for k, v in data.items())


def run(domain, transport, options):
    key = options.get("hibp_key")
    if not key:
        return SourceResult(ID, "skipped", "HIBP_API_KEY is not set (the domain search needs a Core or Pro key)")
    try:
        st, data, foreign = call(transport, "https://haveibeenpwned.com/api/v3/breachedDomain/%s" % quote(domain, safe=""), key)
    except NetworkRefused as e:
        return SourceResult(ID, "error", "HIBP domain search failed (%s)" % failed(e))
    if foreign:
        return SourceResult(ID, "error", "HIBP sent a 404 with a body, which is not its 'nothing found' answer (HTTP 404)")
    if st == 403:
        return SourceResult(ID, "skipped", "HIBP refused: the domain is not verified in your HIBP dashboard, or it is beyond your plan's limits (HTTP 403)")
    if st in (401, 429):
        return SourceResult(ID, "error", "HIBP: %s (HTTP %d)" % ("the key was rejected" if st == 401 else "rate limited, try again later", st))
    if st == 404:
        return SourceResult(ID, "ok", findings=[Finding("hibp-domain.none", ID, "info", "HIBP lists no addresses at this domain in the breaches it holds", {},
                                                        "This only covers breaches HIBP has loaded. It does not promise nobody at the domain was exposed.")], attribution=ATTRIBUTION)
    if st != 200 or not _valid(data):
        return SourceResult(ID, "error", "HIBP domain search gave no usable answer (HTTP %s)" % st)

    by_breach = {}
    for alias, names in data.items():
        for n in set(names):
            by_breach.setdefault(n, set()).add(alias)
    people = len(data)
    include = bool(options.get("include_accounts"))

    # HIBP's public list says which breaches are sensitive and what each one exposed.
    meta, note = {}, ""
    try:
        st2, lst, _ = call(transport, BREACH_LIST)
        if st2 == 200 and isinstance(lst, list):
            meta = {b["Name"]: b for b in lst if isinstance(b, dict) and isinstance(b.get("Name"), str)}
        else:
            note = "HIBP's public breach list was not usable (HTTP %s)" % st2
    except NetworkRefused as e:
        note = "HIBP's public breach list could not be read (%s)" % failed(e)
    if not meta and not note:
        note = "HIBP's public breach list was empty"

    found = [Finding("hibp-domain.summary", ID, "medium", "%d address%s at this domain appear%s in %d breach%s" % (
        people, "" if people == 1 else "es", "s" if people == 1 else "", len(by_breach), "" if len(by_breach) == 1 else "es"),
        {"addresses": people, "breaches": len(by_breach)}, _FIX)]
    hidden, unrated = 0, 0
    for name in sorted(by_breach):
        aliases = sorted(by_breach[name])
        ev = {"addresses_on_domain": len(aliases)}
        if include:
            ev["accounts"] = ["%s@%s" % (a, domain) for a in aliases[:MAX_ACCOUNTS]]
            if len(aliases) > MAX_ACCOUNTS:
                ev["accounts_omitted"] = len(aliases) - MAX_ACCOUNTS
        m = meta.get(name)
        if m is None or m.get("IsSensitive") is not False:
            # Named only when HIBP's list positively says "not sensitive". Missing, null or true: never named, and unrated.
            hidden += 1
            sensitive = m is not None and m.get("IsSensitive") is True
            if not sensitive:
                unrated += 1
            found.append(Finding("hibp-domain.breach:other%d" % hidden, ID, "medium",
                                 "A breach that HIBP %s includes %d address%s at this domain" % ("marks as sensitive" if sensitive else "gives no usable details for", len(aliases), "" if len(aliases) == 1 else "es"),
                                 ev, _FIX))
            continue
        classes = [str(c) for c in m.get("DataClasses") or []]
        ev.update({"breach": str(m.get("Title") or name), "date": str(m.get("BreachDate") or ""), "data_classes": classes})
        found.append(Finding("hibp-domain.breach:%s" % name, ID, _severity(classes), "%d address%s at this domain %s in the %s breach" % (
            len(aliases), "" if len(aliases) == 1 else "es", "is" if len(aliases) == 1 else "are", ev["breach"]), ev, _FIX))
    if note:
        return SourceResult(ID, "partial", note + "; breaches are not named or rated", found, attribution=ATTRIBUTION)
    if unrated:
        return SourceResult(ID, "partial", "HIBP's breach list gave no usable details for %d breach%s; they are counted but not named or rated" % (unrated, "" if unrated == 1 else "es"), found, attribution=ATTRIBUTION)
    return SourceResult(ID, "ok", findings=found, attribution=ATTRIBUTION)
