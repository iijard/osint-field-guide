"""Shodan, with your own key (SHODAN_API_KEY): names it knows for the domain and what it has seen open on the
domain's main addresses. This reads Shodan's index; it does not touch the domain's servers.

Cost: one query credit for the name lookup. Host lookups are capped at MAX_IPS addresses.
Shared and CDN addresses show other customers' services, so every port finding says to confirm the address is yours.
The key goes in the request URL (Shodan's design); it is never written to the log or the report.
"""
from __future__ import annotations

import ipaddress
import time
from urllib.parse import quote

from ..findings import Finding, SourceResult
from ..net import NetworkRefused
from ._util import capped, clean_names, failed, get_json

ID = "shodan"
MODE = "org"
MAX_IPS = 5
_HIGH = {23, 445, 139, 3389, 5900, 1433, 3306, 5432, 6379, 9200, 27017, 11211, 2375, 5984, 1521, 2049, 5601}
_MEDIUM = {21, 22, 111, 161}
_NORMAL = {80, 443, 25, 110, 143, 465, 587, 993, 995}
_ERRORS = {401: "the key was rejected", 402: "the plan or query credits do not allow this lookup", 403: "the plan does not allow this lookup", 429: "rate limited"}


def plan(domain, options):
    if not options.get("shodan_key"):
        return ["(skipped: set SHODAN_API_KEY to include Shodan)"]
    return ["HTTPS api.shodan.io /dns/domain/%s (uses 1 query credit)" % domain,
            "DNS A %s (to find the addresses to look up)" % domain,
            "HTTPS api.shodan.io /shodan/host/<address> (at most %d)" % MAX_IPS]


def _is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _sev(port):
    return "high" if port in _HIGH else "medium" if port in _MEDIUM else "info" if port in _NORMAL else "low"


def run(domain, transport, options):
    key = options.get("shodan_key")
    if not key:
        return SourceResult(ID, "skipped", "SHODAN_API_KEY is not set")
    pause = options.get("pause", time.sleep)
    found, problems = [], []

    def F(fid, severity, title, evidence=None, fix=""):
        found.append(Finding(fid, ID, severity, title, evidence or {}, fix))

    def get(path):
        try:
            st, data = get_json(transport, "https://api.shodan.io%s%skey=%s" % (path, "&" if "?" in path else "?", quote(key, safe="")))
        except NetworkRefused as e:
            return None, None, failed(e)
        return st, data, ""

    st, data, err = get("/dns/domain/%s" % quote(domain, safe=""))
    if err:
        return SourceResult(ID, "error", "Shodan lookup failed (%s)" % err)
    if st in _ERRORS:
        return SourceResult(ID, "error", "Shodan: %s (HTTP %d)" % (_ERRORS[st], st))
    if st == 200 and isinstance(data, dict):
        subs, _ = clean_names(["%s.%s" % (s, domain) if s else domain for s in data.get("subdomains") or [] if isinstance(s, str)], domain)
        if subs:
            F("shodan.names.list", "info", "Host names Shodan knows for this domain", {"count": len(subs), "names": capped(subs)})
        if data.get("more"):
            problems.append("Shodan has more names than the first page returned")
    elif st != 404:
        return SourceResult(ID, "error", "Shodan answered HTTP %s" % st)

    addrs = []
    for rdtype in ("A", "AAAA"):
        a = transport.dns(domain, rdtype)
        if a.status == "error":
            problems.append("could not look up the domain's %s records (%s)" % (rdtype, a.reason or "dns error"))
        addrs += sorted({r.strip() for r in a.records if _is_ip(r.strip())})
    ips = addrs[:MAX_IPS]
    if len(addrs) > MAX_IPS:
        problems.append("the domain has %d addresses and only the first %d were looked up" % (len(addrs), MAX_IPS))
    for n, ip in enumerate(ips, 1):
        pause(1.1)  # Shodan allows about one request a second
        st, host, err = get("/shodan/host/%s" % ip)
        if err:
            problems.append("host lookup failed (%s)" % err)
            continue
        if st == 404:
            continue  # nothing known about this address
        if st in _ERRORS:
            problems.append("host lookup: %s (HTTP %d)" % (_ERRORS[st], st))
            continue
        if st != 200 or not isinstance(host, dict) or not ("ip_str" in host or "ports" in host or "data" in host):
            problems.append("host lookup gave no usable answer (HTTP %s)" % st)
            continue
        tag = "addr%d" % n  # a report-local number: ids never carry or encode the address
        svc = {}
        for d in host.get("data") or []:
            if isinstance(d, dict) and isinstance(d.get("port"), int):
                svc.setdefault(d["port"], d)
        for port in sorted(set(svc) | {p for p in host.get("ports") or [] if isinstance(p, int)}):
            d = svc.get(port, {})
            ev = {"address": ip, "port": port, "organization": str(host.get("org") or "")}
            if d.get("product"):
                ev["product"] = " ".join(str(x) for x in (d.get("product"), d.get("version")) if x)
            F("shodan.port:%s:%d" % (tag, port), _sev(port), "Port %d is open on %s according to Shodan" % (port, ip), ev,
              "Confirm the address is yours (shared and CDN addresses show other customers' services). Close or firewall ports that need not be public." if _sev(port) in ("high", "medium", "low") else "")
        vulns = sorted(str(v) for v in host.get("vulns") or [])
        if vulns:
            F("shodan.vulns:%s" % tag, "high", "Shodan lists known vulnerabilities for %s" % ip, {"address": ip, "cves": capped(vulns, 20)},
              "Confirm the address is yours, then patch or retire the affected service.")

    if problems:
        return SourceResult(ID, "partial", "; ".join(problems), found)
    return SourceResult(ID, "ok", findings=found)
