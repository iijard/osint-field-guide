"""Small helpers shared by the HTTP sources."""
from __future__ import annotations

import json
import re

from ..net import NetworkRefused

_NAME = re.compile(r"^[a-z0-9_.-]+$")


def get_json(transport, url, headers=None):
    """GET and parse JSON. Returns (status, parsed_or_None). Network failures raise NetworkRefused."""
    ans = transport.http_get(url, headers)
    try:
        return ans.status, json.loads(ans.body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return ans.status, None


def in_scope(name: str, domain: str) -> bool:
    return name == domain or name.endswith("." + domain)


def clean_names(raw_names, domain):
    """Lowercase, split off wildcards, drop anything outside the audited domain or malformed.
    Certificates can list other customers' names on the same certificate; those are not ours to report."""
    hosts, wild = set(), set()
    for n in raw_names:
        n = (n or "").strip().lower().rstrip(".")
        bare = n[2:] if n.startswith("*.") else n
        if not bare or not _NAME.match(bare) or bare.startswith((".", "-")) or ".." in bare or "*" in bare or not in_scope(bare, domain):
            continue
        (wild if n.startswith("*.") else hosts).add(n)
    return sorted(hosts), sorted(wild)


def capped(items, limit=200):
    items = list(items)
    return items[:limit] + (["... and %d more" % (len(items) - limit)] if len(items) > limit else [])


def failed(e) -> str:
    return e.args[0] if isinstance(e, NetworkRefused) and e.args else type(e).__name__
