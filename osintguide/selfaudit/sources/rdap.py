"""Domain registration data (RDAP): expiry, transfer lock, registrar and whether contact details are public.

The IANA bootstrap file says which registry server answers for a top-level domain. That server is the only
extra host this source talks to, and only over HTTPS. Some registries publish plain http only: those are skipped.
The registry host must resolve only to public addresses. (A name could still change its answer between that
check and the connection; this is noted in BACKLOG.md.)
RDAP answers are for registrable domains (example.com); for a subdomain the registry has no record.
"""
from __future__ import annotations

import datetime
import ipaddress
import re
from urllib.parse import quote, urlparse

from ..findings import Finding, SourceResult
from ..net import NetworkRefused
from ._util import failed, get_json

ID = "rdap"
MODE = "org"
BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
_DATE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?$", re.I)
_EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[A-Za-z]{2,}")
_PHONE = re.compile(r"^(?:tel:)?\+?[\d\s().-]{7,}$", re.I)
_LOCKS = {"clienttransferprohibited", "servertransferprohibited"}
_CONTACT_ROLES = {"registrant", "administrative", "technical", "billing"}


def plan(domain, options):
    return ["HTTPS data.iana.org /rdap/dns.json (to find the registry server for .%s)" % domain.rsplit(".", 1)[-1],
            "DNS A and AAAA for that registry server (it must resolve to public addresses only)",
            "HTTPS <that registry's RDAP server> /domain/%s" % domain]


def _parse_date(text):
    """A full timestamp as a timezone-aware instant. A missing offset is read as UTC."""
    m = _DATE.match(str(text or "").strip())
    if not m:
        return None
    tz = datetime.timezone.utc
    off = m.group(7)
    if off and off.upper() != "Z":
        sign = -1 if off[0] == "-" else 1
        digits = off[1:].replace(":", "")
        tz = datetime.timezone(sign * datetime.timedelta(hours=int(digits[:2]), minutes=int(digits[2:])))
    try:
        return datetime.datetime(*map(int, m.groups()[:6]), tzinfo=tz)
    except ValueError:
        return None


def _public_only(transport, host):
    """The registry host must resolve, and only to public addresses (never loopback, private or link-local)."""
    seen = 0
    for rdtype in ("A", "AAAA"):
        ans = transport.dns(host, rdtype)
        if ans.status == "error":
            raise NetworkRefused("could not resolve the registry host (%s)" % (ans.reason or "dns error"))
        for r in ans.records:
            seen += 1
            try:
                ok = ipaddress.ip_address(r.strip()).is_global
            except ValueError:
                ok = False
            if not ok:
                raise NetworkRefused("the registry host resolves to a non-public address")
    if not seen:
        raise NetworkRefused("the registry host has no address")


def _vcard(entity):
    """Return a list of (property, value) from an RDAP entity's jCard."""
    out = []
    arr = entity.get("vcardArray")
    if isinstance(arr, list) and len(arr) == 2 and isinstance(arr[1], list):
        for p in arr[1]:
            if isinstance(p, list) and len(p) >= 4:
                out.append((str(p[0]).lower(), p[3]))
    return out


def _walk(entities):
    for e in entities or []:
        if isinstance(e, dict):
            yield e
            yield from _walk(e.get("entities"))


def _base_for(tld, services):
    for svc in services:
        if isinstance(svc, list) and len(svc) == 2 and tld in [str(t).lower() for t in svc[0]]:
            for u in svc[1]:
                if str(u).startswith("https://"):
                    return str(u)
            return ""
    return None


def run(domain, transport, options):
    tld = domain.rsplit(".", 1)[-1]
    try:
        st, boot = get_json(transport, BOOTSTRAP)
    except NetworkRefused as e:
        return SourceResult(ID, "error", "could not read the RDAP bootstrap (%s)" % failed(e))
    if st != 200 or not isinstance(boot, dict) or not isinstance(boot.get("services"), list):
        return SourceResult(ID, "error", "the RDAP bootstrap answer was not usable (HTTP %s)" % st)
    base = _base_for(tld, boot["services"])
    if base is None:
        return SourceResult(ID, "skipped", "no RDAP server is listed for .%s" % tld)
    if not base:
        return SourceResult(ID, "skipped", "the registry for .%s publishes RDAP over plain http only, which is not used" % tld)
    host = urlparse(base).hostname or ""
    try:
        transport.admit_host(host)
        _public_only(transport, host)
        st, data = get_json(transport, base.rstrip("/") + "/domain/" + quote(domain, safe=""))
    except NetworkRefused as e:
        return SourceResult(ID, "error", "registry lookup failed (%s)" % failed(e))

    found = []

    def F(fid, severity, title, evidence=None, fix=""):
        found.append(Finding(fid, ID, severity, title, evidence or {}, fix))

    # a 404 only means "no such domain" when the registry itself says so in RDAP's JSON error format
    if st == 404 and isinstance(data, dict):
        F("rdap.not-found", "info", "The registry has no record of this exact name (it may be a subdomain, or not registered)")
        return SourceResult(ID, "ok", findings=found)
    if st != 200 or not isinstance(data, dict) or str(data.get("objectClassName", "")).lower() != "domain":
        return SourceResult(ID, "error", "the registry answer was not a domain record (HTTP %s)" % st)

    events = {str(ev.get("eventAction", "")).lower(): ev.get("eventDate") for ev in data.get("events") or [] if isinstance(ev, dict)}
    exp = _parse_date(events.get("expiration"))
    now = options.get("now")
    if exp:
        date = exp.strftime("%Y-%m-%d")
        days = (exp - now).days if now else None
        if days is not None and exp < now:
            F("rdap.expiry.expired", "high", "The registration has expired", {"expires": date}, "Renew it now; an expired domain can be taken over by someone else.")
        elif days is not None and days <= 14:
            F("rdap.expiry.soon", "high", "The registration expires within 14 days", {"expires": date}, "Renew it, and turn on auto-renew.")
        elif days is not None and days <= 30:
            F("rdap.expiry.soon", "medium", "The registration expires within 30 days", {"expires": date}, "Renew it, and turn on auto-renew.")
        else:
            F("rdap.expiry.date", "info", "Registration expiry date", {"expires": date})
    else:
        F("rdap.expiry.unknown", "info", "The registry did not show an expiry date")

    statuses = {re.sub(r"[^a-z]", "", str(s).lower()) for s in data.get("status") or []}
    if not statuses & _LOCKS:
        F("rdap.lock.missing", "low", "No transfer lock is shown in the registration status", {"status": sorted(str(s) for s in data.get("status") or [])},
          "Ask the registrar to enable the transfer lock, if the registry supports it.")

    registrar, emails, phones = None, set(), 0
    for ent in _walk(data.get("entities")):
        roles = {str(r).lower() for r in ent.get("roles") or []}
        props = _vcard(ent)
        if "registrar" in roles and registrar is None:
            registrar = next((str(v) for k, v in props if k == "fn" and v), None)
        if roles & _CONTACT_ROLES:
            for k, v in props:
                v = v.strip() if isinstance(v, str) else ""
                if v.lower().startswith("mailto:"):
                    v = v[7:]
                if k == "email" and _EMAIL.fullmatch(v):
                    emails.add(v)
                elif k == "tel" and _PHONE.match(v) and len(re.findall(r"\d", v)) >= 7:
                    phones += 1
    if registrar:
        F("rdap.registrar", "info", "Registrar", {"registrar": registrar})
    if emails or phones:
        ev = {"emails": sorted(emails)}
        if phones:
            ev["phone_numbers_public"] = phones  # counted, not copied into the report
        F("rdap.contacts.public", "medium", "Registration contact details (email or phone) are public", ev,
          "Turn on privacy or redaction with your registrar, and use a role mailbox for the contact.")
    return SourceResult(ID, "ok", findings=found)
