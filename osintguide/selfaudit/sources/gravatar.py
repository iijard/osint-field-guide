"""Gravatar: whether a public profile is tied to your email address, and what it shows a stranger.

Only a one-way hash of the address is sent (SHA-256 of the lowercased address). No key is used, so the answer is
what any stranger would see: that is the point. Without a key Gravatar shows at most four linked accounts.
"""
from __future__ import annotations

import hashlib

from ..findings import Finding, SourceResult
from ..net import NetworkRefused
from ._util import failed, get_json

ID = "gravatar"
MODE = "person"
_FIELDS = ("display_name", "location", "description", "job_title", "company", "pronouns", "pronunciation")


def _hash(email):
    return hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()


def plan(email, options):
    return ["HTTPS api.gravatar.com /v3/profiles/<SHA-256 hash of your email address>  (the address itself is not sent)"]


def run(email, transport, options):
    try:
        st, data = get_json(transport, "https://api.gravatar.com/v3/profiles/" + _hash(email))
    except NetworkRefused as e:
        return SourceResult(ID, "error", "Gravatar lookup failed (%s)" % failed(e))
    if st == 429:
        return SourceResult(ID, "error", "Gravatar: rate limited (HTTP 429)")
    # a 404 only means "no profile" when Gravatar says so in JSON; a gateway page proves nothing
    if st == 404 and isinstance(data, dict) and any(data.get(k) for k in ("error", "code", "message")):
        return SourceResult(ID, "ok", findings=[Finding("gravatar.none", ID, "info", "No public Gravatar profile is tied to this address")])
    if st != 200 or not isinstance(data, dict) or "hash" not in data:
        return SourceResult(ID, "error", "Gravatar gave no usable answer (HTTP %s)" % st)

    shown = [f for f in _FIELDS if data.get(f)]
    accounts = sorted({str(a.get("service_label") or a.get("service_type") or "account") for a in data.get("verified_accounts") or [] if isinstance(a, dict)})
    ev = {"fields_shown": shown}
    if accounts:
        ev["linked_accounts"] = accounts
    sev = "low" if (set(shown) - {"display_name"} or accounts) else "info"
    return SourceResult(ID, "ok", findings=[Finding(
        "gravatar.profile.public", ID, sev, "A public Gravatar profile is tied to this address", ev,
        "Anyone who knows your address can see this. Edit or hide these fields, or delete the profile, at gravatar.com.")])
