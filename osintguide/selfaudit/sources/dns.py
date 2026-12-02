"""DNS and mail records for the domain. Public DNS only; never contacts the domain's own servers directly.

Meant for a registrable domain (example.com). For a subdomain, the record checks look at that exact name only:
a policy inherited from the parent domain (DMARC, CAA, DNSSEC) is not followed.
"""
from __future__ import annotations

import re

from ..findings import Finding, SourceResult

ID = "dns"
MODE = "org"
_CHUNK = re.compile(r'"([^"]*)"')
_SPF = re.compile(r"v=spf1(\s|$)", re.I)
_DMARC = re.compile(r"v=dmarc1\s*(;|$)", re.I)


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

    found, errors = [], []

    def Q(name, rdtype):
        a = transport.dns(name, rdtype)
        if a.status == "error":
            errors.append("%s %s: %s" % (rdtype, name, a.reason or "error"))
        return a

    ns = Q(domain, "NS")
    if ns.status == "nxdomain":
        found.append(F("dns.domain.nxdomain", "medium", "The domain does not exist in DNS", fix="Check the spelling, or that the domain is registered and delegated."))
        return SourceResult(ID, "ok", findings=found)
    if ns.status == "error":
        return SourceResult(ID, "error", ns.reason or "dns error")
    if ns.records:
        found.append(F("dns.ns.list", "info", "Name servers", {"records": sorted(r.rstrip(".").lower() for r in ns.records)}))

    mx = Q(domain, "MX")
    real_mx = [r for r in mx.records if r.split()[-1] != "."]  # "0 ." is the null MX: the domain says it takes no mail
    has_mail = True if mx.status == "error" else bool(real_mx)
    if mx.status != "error":
        if real_mx:
            found.append(F("dns.mx.list", "info", "Mail servers", {"records": sorted(r.rstrip(".").lower() for r in real_mx)}))
        else:
            found.append(F("dns.mx.none", "info", "No mail servers published"))

    txt = Q(domain, "TXT")
    if txt.status != "error":
        spf = sorted(txt_value(r) for r in txt.records if _SPF.match(txt_value(r)))
        if len(spf) > 1:
            found.append(F("dns.spf.multiple", "medium", "More than one SPF record (receivers treat this as an error)", {"records": spf}, "Merge them into one record."))
        elif not spf:
            found.append(F("dns.spf.missing", "medium" if has_mail else "low", "No SPF record", fix="Publish an SPF record; use `v=spf1 -all` if the domain sends no mail."))
        else:
            rec = spf[0]
            low = rec.lower()
            allm = re.search(r"(?:^|\s)([+?~-]?)all(?:\s|$)", low)
            qual = allm.group(1) if allm else None
            if re.search(r"(?:^|\s)redirect=", low):
                found.append(F("dns.spf.redirect", "info", "SPF hands its decision to another domain (redirect=)", {"record": rec}))
            elif allm and qual in ("+", ""):
                found.append(F("dns.spf.permissive", "high", "SPF allows anyone to send as this domain", {"record": rec}, "End the record with -all (or ~all while testing)."))
            elif allm and qual == "?":
                found.append(F("dns.spf.neutral", "medium", "SPF ends in ?all (neutral): it states no policy", {"record": rec}, "End the record with -all (or ~all while testing)."))
            elif qual == "~":
                found.append(F("dns.spf.softfail", "low", "SPF ends in ~all (soft fail)", {"record": rec}, "Move to -all once legitimate senders are listed."))
            elif qual == "-":
                found.append(F("dns.spf.ok", "info", "SPF ends in -all", {"record": rec}))
            else:
                found.append(F("dns.spf.no-all", "low", "SPF has no all mechanism", {"record": rec}, "End the record with -all."))

    dm = Q("_dmarc." + domain, "TXT")
    if dm.status != "error":
        dmarc = sorted(txt_value(r) for r in dm.records if _DMARC.match(txt_value(r)))
        if len(dmarc) > 1:
            found.append(F("dns.dmarc.multiple", "medium", "More than one DMARC record (receivers ignore them all)", {"records": dmarc}, "Keep exactly one record."))
        elif not dmarc:
            found.append(F("dns.dmarc.missing", "medium" if has_mail else "low", "No DMARC record at this name", fix="Publish _dmarc with p=none and a rua address, then tighten."))
        else:
            pol = re.search(r"(?:^|;)\s*p\s*=\s*(\w+)", dmarc[0].lower())
            p = pol.group(1) if pol else None
            if p in ("quarantine", "reject"):
                found.append(F("dns.dmarc.enforced", "info", "DMARC policy is %s" % p, {"record": dmarc[0]}))
            else:
                found.append(F("dns.dmarc.policy-none", "medium", "DMARC is p=%s: spoofed mail is not blocked" % (p or "unset"), {"record": dmarc[0]}, "Move to p=quarantine, then p=reject, once reports look clean."))

    caa = Q(domain, "CAA")
    if caa.status != "error" and not caa.records:
        found.append(F("dns.caa.missing", "low", "No CAA record at this name: any certificate authority may issue unless a parent domain restricts it", fix="Publish CAA records naming the authorities you use."))

    ds = Q(domain, "DS")
    if ds.status != "error" and not ds.records:
        found.append(F("dns.dnssec.missing", "info", "No DS record for this name at its parent (DNSSEC not enabled here)"))

    for sel in options.get("dkim_selectors", []):
        d = Q("%s._domainkey.%s" % (sel, domain), "TXT")
        if d.status == "error":
            continue
        keys = [txt_value(r) for r in d.records if txt_value(r).lower().startswith("v=dkim1") or re.search(r"(^|;)\s*p\s*=", txt_value(r), re.I)]
        if not keys:
            found.append(F("dns.dkim.missing:%s" % sel, "low", "No DKIM key for selector %s" % sel, fix="Check the selector name with your mail provider."))
            continue
        m = re.search(r"(?:^|;)\s*p\s*=\s*([^;\s]*)", keys[0], re.I)
        if m and m.group(1):
            found.append(F("dns.dkim.present:%s" % sel, "info", "DKIM key published for selector %s" % sel))
        else:
            found.append(F("dns.dkim.revoked:%s" % sel, "medium", "DKIM key for selector %s is empty (revoked)" % sel, fix="Publish a new key, or retire the selector."))

    if errors:
        return SourceResult(ID, "partial", "; ".join(errors), found)
    return SourceResult(ID, "ok", findings=found)
