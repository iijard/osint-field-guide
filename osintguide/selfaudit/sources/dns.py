"""DNS and mail records for the domain. Public DNS only; never contacts the domain's own servers directly."""
from __future__ import annotations

import re

from ..findings import Finding, SourceResult

ID = "dns"
_CHUNK = re.compile(r'"([^"]*)"')


def txt_value(rec: str) -> str:
    """dnspython prints TXT data as one or more quoted chunks; join them."""
    chunks = _CHUNK.findall(rec)
    return "".join(chunks) if chunks else rec.strip('"')


def _queries(domain, options):
    q = [("NS", domain), ("MX", domain), ("TXT", domain), ("TXT", "_dmarc." + domain), ("CAA", domain), ("DS", domain)]
    for sel in options.get("dkim_selectors", []):
        q.append(("TXT", "%s._domainkey.%s" % (sel, domain)))
    return q


def plan(domain, options):
    return ["DNS %s %s" % q for q in _queries(domain, options)]


def run(domain, transport, options):
    def F(fid, severity, title, evidence=None, fix=""):
        return Finding(fid, ID, severity, title, evidence or {}, fix)

    found = []

    ns = transport.dns(domain, "NS")
    if ns.status == "nxdomain":
        found.append(F("dns.domain.nxdomain", "medium", "The domain does not exist in DNS", fix="Check the spelling, or that the domain is registered and delegated."))
        return SourceResult(ID, "ok", findings=found)
    if ns.status == "error":
        return SourceResult(ID, "error", ns.reason or "dns error")
    if ns.records:
        found.append(F("dns.ns.list", "info", "Name servers", {"records": sorted(r.rstrip(".").lower() for r in ns.records)}))

    mx = transport.dns(domain, "MX")
    has_mail = bool(mx.records) and not all(r.split()[-1] == "." for r in mx.records)
    if mx.records:
        found.append(F("dns.mx.list", "info", "Mail servers", {"records": sorted(r.rstrip(".").lower() for r in mx.records)}))
    else:
        found.append(F("dns.mx.none", "info", "No mail servers published"))

    txt = transport.dns(domain, "TXT")
    spf = [txt_value(r) for r in txt.records if txt_value(r).lower().startswith("v=spf1")]
    if len(spf) > 1:
        found.append(F("dns.spf.multiple", "medium", "More than one SPF record (receivers treat this as an error)", {"records": spf}, "Merge them into one record."))
    elif not spf:
        found.append(F("dns.spf.missing", "medium" if has_mail else "low", "No SPF record", fix="Publish an SPF record; use `v=spf1 -all` if the domain sends no mail."))
    else:
        rec = spf[0]
        allm = re.search(r"\s([+?~-]?)all\b", rec.lower())
        qual = allm.group(1) if allm else None
        if qual in ("+", "", "?") and allm:
            found.append(F("dns.spf.permissive", "high", "SPF allows anyone to send as this domain", {"record": rec}, "End the record with -all (or ~all while testing)."))
        elif qual == "~":
            found.append(F("dns.spf.softfail", "low", "SPF ends in ~all (soft fail)", {"record": rec}, "Move to -all once legitimate senders are listed."))
        elif qual == "-":
            found.append(F("dns.spf.ok", "info", "SPF ends in -all", {"record": rec}))
        else:
            found.append(F("dns.spf.no-all", "low", "SPF has no all mechanism", {"record": rec}, "End the record with -all."))

    dm = transport.dns("_dmarc." + domain, "TXT")
    dmarc = [txt_value(r) for r in dm.records if txt_value(r).lower().startswith("v=dmarc1")]
    if not dmarc:
        found.append(F("dns.dmarc.missing", "medium" if has_mail else "low", "No DMARC record", fix="Publish _dmarc with p=none and a rua address, then tighten."))
    else:
        pol = re.search(r"\bp\s*=\s*(\w+)", dmarc[0].lower())
        p = pol.group(1) if pol else None
        if p in ("quarantine", "reject"):
            found.append(F("dns.dmarc.enforced", "info", "DMARC policy is %s" % p, {"record": dmarc[0]}))
        else:
            found.append(F("dns.dmarc.policy-none", "medium", "DMARC is p=%s: spoofed mail is not blocked" % (p or "unset"), {"record": dmarc[0]}, "Move to p=quarantine, then p=reject, once reports look clean."))

    caa = transport.dns(domain, "CAA")
    if not caa.records:
        found.append(F("dns.caa.missing", "low", "No CAA record: any certificate authority may issue for this domain", fix="Publish CAA records naming the authorities you use."))

    ds = transport.dns(domain, "DS")
    if not ds.records:
        found.append(F("dns.dnssec.missing", "info", "DNSSEC is not enabled (no DS record at the parent)"))

    for sel in options.get("dkim_selectors", []):
        d = transport.dns("%s._domainkey.%s" % (sel, domain), "TXT")
        if d.records:
            found.append(F("dns.dkim.present:%s" % sel, "info", "DKIM key published for selector %s" % sel))
        else:
            found.append(F("dns.dkim.missing:%s" % sel, "low", "No DKIM key for selector %s" % sel, fix="Check the selector name with your mail provider."))

    return SourceResult(ID, "ok", findings=found)
