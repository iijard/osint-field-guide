"""Certificate transparency: which host names have had public certificates.

Tries crt.sh first (free, best effort, often slow). If it fails, falls back to Cert Spotter, which asks for an
API token (CERTSPOTTER_API_TOKEN) for regular use. Only names inside the audited domain are reported.
"""
from __future__ import annotations

import re
from urllib.parse import quote

from ..findings import Finding, SourceResult
from ..net import NetworkRefused
from ._util import capped, clean_names, failed, get_json

ID = "ct"
MODE = "org"
CERTSPOTTER_PAGE = 100  # a full page means there may be more; we read the first page only
# Host names that often point at systems not meant for the public.
_SENSITIVE = re.compile(
    r"(^|[.-])(dev|devel|stage|staging|test|testing|qa|uat|internal|intranet|admin|vpn|jenkins|gitlab|git|jira|"
    r"confluence|sandbox|beta|old|backup|db|sql|rdp|ssh|sftp|ftp|grafana|kibana|sentry|bastion|phpmyadmin)[0-9]*($|[.-])"
)
_ISSUER_CN = re.compile(r"(?:^|,\s*)(?:O|CN)=([^,]+)")


def plan(domain, options):
    lines = ["HTTPS crt.sh /?q=%%%s&output=json" % domain]
    lines.append("HTTPS api.certspotter.com /v1/issuances?domain=%s (only if crt.sh fails%s)" % (domain, "; using your CERTSPOTTER_API_TOKEN" if options.get("certspotter_token") else "; no token set, so the free evaluation tier"))
    return lines


def _crtsh(domain, transport):
    status, data = get_json(transport, "https://crt.sh/?q=%s&output=json" % quote("%" + domain, safe=""))
    if status != 200 or not isinstance(data, list):
        raise NetworkRefused("crt.sh answered HTTP %s" % status if status != 200 else "crt.sh sent an unreadable answer")
    names, issuers = [], set()
    for row in data:
        if not isinstance(row, dict) or "name_value" not in row:
            raise NetworkRefused("crt.sh sent rows in an unexpected shape")
        names += str(row.get("name_value") or "").split("\n")
        m = _ISSUER_CN.search(str(row.get("issuer_name") or ""))
        if m:
            issuers.add(m.group(1).strip())
    return names, issuers, False


def _certspotter(domain, transport, token):
    url = "https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names&expand=issuer" % quote(domain, safe="")
    status, data = get_json(transport, url, {"Authorization": "Bearer " + token} if token else None)
    if status != 200 or not isinstance(data, list):
        raise NetworkRefused("Cert Spotter answered HTTP %s" % status if status != 200 else "Cert Spotter sent an unreadable answer")
    names, issuers = [], set()
    for row in data:
        if not isinstance(row, dict) or not isinstance(row.get("dns_names"), list):
            raise NetworkRefused("Cert Spotter sent rows in an unexpected shape")
        names += [str(n) for n in row["dns_names"]]
        iss = row.get("issuer")
        if isinstance(iss, dict):
            nm = iss.get("friendly_name") or iss.get("name")
            if nm:
                m = _ISSUER_CN.search(str(nm))
                issuers.add((m.group(1) if m else str(nm)).strip())
    return names, issuers, len(data) >= CERTSPOTTER_PAGE


def run(domain, transport, options):
    reasons = []
    try:
        names, issuers, truncated = _crtsh(domain, transport)
        note = ""
    except NetworkRefused as e:
        reasons.append("crt.sh unavailable (%s)" % failed(e))
        token = options.get("certspotter_token")
        try:
            names, issuers, truncated = _certspotter(domain, transport, token)
        except NetworkRefused as e2:
            reasons.append("Cert Spotter unavailable (%s)" % failed(e2))
            return SourceResult(ID, "error", "; ".join(reasons))
        note = "; ".join(reasons) + "; used Cert Spotter" + ("" if token else " without a token (evaluation tier; set CERTSPOTTER_API_TOKEN for regular use)")

    hosts, wild = clean_names(names, domain)
    found = []

    def F(fid, severity, title, evidence=None, fix=""):
        found.append(Finding(fid, ID, severity, title, evidence or {}, fix))

    if not hosts and not wild and note:
        # the fallback may not cover every past certificate, so an empty answer proves nothing
        return SourceResult(ID, "partial", note + "; Cert Spotter showed no certificates, which does not rule out older ones", found)
    if hosts:
        F("ct.hosts.list", "info", "Host names seen in public certificates", {"count": len(hosts), "names": capped(hosts)})
    elif not wild:
        F("ct.hosts.none", "info", "No public certificates found for this domain")
    if wild:
        F("ct.wildcard", "info", "Wildcard certificates exist (they hide which host names are in use)", {"names": capped(wild)})
    odd = [h for h in hosts if _SENSITIVE.search(h[: -len(domain)] if h.endswith(domain) else h)]
    if odd:
        F("ct.names.internal-looking", "low", "Host names that suggest internal or admin systems are public", {"names": capped(odd)}, "Confirm each is meant to be reachable. A public certificate name cannot be removed, so rename systems you do not want advertised and keep them behind a login or VPN.")
    if issuers:
        F("ct.issuers.list", "info", "Certificate authorities that issued these certificates", {"issuers": sorted(issuers)})

    if truncated:
        return SourceResult(ID, "partial", (note + "; " if note else "") + "Cert Spotter returned a full page, so older issuances may be missing", found)
    return SourceResult(ID, "ok", note, found)
