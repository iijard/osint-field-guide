"""Have I Been Pwned: breaches that list your email address. Needs your own paid key (HIBP_API_KEY).

HIBP's data is licensed CC BY 4.0: the report must credit haveibeenpwned.com, so this source sets an attribution.
HIBP only returns breaches it may disclose publicly, so "none found" is never a promise that an address is safe.
The address goes in the request path (percent-encoded); the key goes in a header and is never logged or reported.
"""
from __future__ import annotations

import json
from urllib.parse import quote

from ..findings import Finding, SourceResult
from ..net import NetworkRefused
from ._util import failed

ID = "hibp"
MODE = "person"
ATTRIBUTION = "Breach data from Have I Been Pwned (https://haveibeenpwned.com), licensed CC BY 4.0."
# What was exposed decides how serious a breach is.
_HIGH = {"passwords", "password hints", "credit cards", "bank account numbers", "auth tokens", "security questions and answers",
         "government issued ids", "social security numbers", "passport numbers", "private messages", "payment histories", "partial credit card data"}
_MEDIUM = {"phone numbers", "physical addresses", "dates of birth", "ip addresses", "employers", "job titles", "geographic locations",
           "device information", "browser user agent details", "financial transactions", "purchases"}
_FIX = ("Change the password on that service, and on any other account where you reused it. Use a password manager "
        "so every account has its own, and turn on two-step sign-in.")


def plan(domain_or_email, options):
    if not options.get("hibp_key"):
        return ["(skipped: set HIBP_API_KEY to include Have I Been Pwned; breach lookups need a paid key)"]
    return ["HTTPS haveibeenpwned.com /api/v3/breachedaccount/<your email address>  (your key goes in a header)"]


def call(transport, url, key=None):
    """GET from HIBP. Returns (status, parsed_json_or_None, foreign). `foreign` is True for a 404 that has any body at all:
    HIBP answers "nothing found" with an empty 404, so a page or a JSON error from a gateway must not be read as that."""
    headers = {"Accept": "application/json"}
    if key:
        headers["hibp-api-key"] = key
    ans = transport.http_get(url, headers)
    body = ans.body.strip()
    try:
        data = json.loads(body.decode("utf-8")) if body else None
    except (ValueError, UnicodeDecodeError):
        data = None
    return ans.status, data, bool(ans.status == 404 and body)


def _severity(classes):
    low = {str(c).lower() for c in classes}
    return "high" if low & _HIGH else "medium" if low & _MEDIUM else "low"


def run(email, transport, options):
    key = options.get("hibp_key")
    if not key:
        return SourceResult(ID, "skipped", "HIBP_API_KEY is not set (breach lookups need a paid key)")
    url = "https://haveibeenpwned.com/api/v3/breachedaccount/%s?truncateResponse=false" % quote(email, safe="")
    try:
        st, data, foreign = call(transport, url, key)
    except NetworkRefused as e:
        return SourceResult(ID, "error", "HIBP lookup failed (%s)" % failed(e))
    if foreign:
        return SourceResult(ID, "error", "HIBP sent a 404 with a body, which is not its 'nothing found' answer (HTTP 404)")
    msgs = {400: "the address was refused as malformed", 401: "the key was rejected", 403: "the key or request was refused",
            429: "rate limited, try again in a minute"}
    if st in msgs:
        return SourceResult(ID, "error", "HIBP: %s (HTTP %d)" % (msgs[st], st))
    found = []
    if st == 404:
        found.append(Finding("hibp.none", ID, "info", "Have I Been Pwned lists no public breaches for this address",
                             {}, "This only covers breaches HIBP has loaded and may disclose. It does not promise the address is safe."))
        return SourceResult(ID, "ok", findings=found, attribution=ATTRIBUTION)
    if st != 200 or not isinstance(data, list) or not all(isinstance(b, dict) and b.get("Name") for b in data):
        return SourceResult(ID, "error", "HIBP gave no usable answer (HTTP %s)" % st)

    sensitive = 0
    for b in sorted(data, key=lambda b: str(b["Name"])):
        classes = [str(c) for c in b.get("DataClasses") or []]
        if b.get("IsSensitive"):  # HIBP should not send these here; never name one in a report if it does
            sensitive += 1
            found.append(Finding("hibp.sensitive:%d" % sensitive, ID, _severity(classes), "A breach that HIBP marks as sensitive lists this address",
                                 {"data_classes": classes}, _FIX))
            continue
        ev = {"breach": str(b.get("Title") or b["Name"]), "date": str(b.get("BreachDate") or ""), "data_classes": classes,
              "verified": bool(b.get("IsVerified"))}
        if b.get("IsSpamList"):
            ev["spam_list"] = True
        if b.get("IsMalware"):
            ev["malware"] = True
        found.append(Finding("hibp.breach:%s" % b["Name"], ID, _severity(classes), "Your address appears in the %s breach" % ev["breach"], ev, _FIX))
    return SourceResult(ID, "ok", findings=found, attribution=ATTRIBUTION)
