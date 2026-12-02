"""Masking for reports. Applied to the whole report before it is written."""
from __future__ import annotations

import ipaddress
import re

_EMAIL = re.compile(r"([A-Za-z0-9._%+'!#$&*/=?^`{|}~-])[A-Za-z0-9._%+'!#$&*/=?^`{|}~-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
_IPV4 = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}\b")
# Candidates for IPv6 (including the compressed :: form); each is validated before it is masked.
_IPV6 = re.compile(r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Za-z:])")
# Known token shapes, then long hex strings and long base64-like strings.
_TOKENS = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|"
    r"xox[abprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|[A-Fa-f0-9]{32,}|[A-Za-z0-9+/_-]{40,}={0,2})\b"
)
# Paths and query strings of URLs often carry account tokens (for example report-collection URLs).
_URL = re.compile(r"(https?://[^/\s\"'<>?#]+)([/?#][^\s\"'<>]*)")
_SEGMENT = re.compile(r"[A-Za-z0-9_-]{12,}")


def _mask_email(m):
    return "%s***@%s" % (m.group(1), m.group(2))


def _mask_url(m):
    return m.group(1) + _SEGMENT.sub("[token]", m.group(2))


def _mask_ipv6(m):
    try:
        groups = ipaddress.IPv6Address(m.group(0)).exploded.split(":")
    except ValueError:
        return m.group(0)
    return ":".join(groups[:3]) + ":x"


def redact_text(text: str) -> str:
    text = _EMAIL.sub(_mask_email, text)
    text = _URL.sub(_mask_url, text)
    text = _TOKENS.sub(lambda m: m.group(0)[:4] + "...[token]", text)
    text = _IPV6.sub(_mask_ipv6, text)
    text = _IPV4.sub(lambda m: m.group(1) + ".x", text)
    return text


def redact_obj(obj):
    """Return a copy of a JSON-like structure with every string masked."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [redact_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {k: redact_obj(v) for k, v in obj.items()}
    return obj
