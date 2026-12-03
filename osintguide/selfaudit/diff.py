"""Compare two saved JSON reports of the same target. Offline: it reads two files and makes no request.

A finding that is gone from the newer report counts as resolved only if the source that produces it ran in full
that time. If the source failed, was partial or was left out, the finding is "not rechecked": silence from a source that did
not run is not a fix.
"""
from __future__ import annotations

import json
import os
import stat
from pathlib import Path

from .findings import SEVERITIES

MAX_REPORT = 5_000_000
TOOL = "osint-guide self-audit"


class DiffError(Exception):
    pass


def clean(text, limit=160):
    """Report text can carry other people's data (DNS records, breach titles). Never send control characters to a terminal."""
    s = "".join(c if c.isprintable() else "?" for c in str(text))
    return s if len(s) <= limit else s[: limit - 3] + "..."


def load(path):
    p = Path(path)
    name = clean(p.name, 80)
    fd = None
    try:
        # Open once without blocking (a FIFO would hang), insist on a regular file, and cap the real read.
        fd = os.open(str(p), os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise DiffError("%s is not a regular file" % name)
        with os.fdopen(fd, "rb") as fh:
            fd = None
            raw = fh.read(MAX_REPORT + 1)
        if len(raw) > MAX_REPORT:
            raise DiffError("%s is too large to be a report" % name)
        data = json.loads(raw.decode("utf-8"))
    except DiffError:
        raise
    except OSError as e:
        raise DiffError("cannot read %s: %s" % (name, type(e).__name__))
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise DiffError("%s is not valid JSON" % name)
    finally:
        if fd is not None:
            os.close(fd)
    if not isinstance(data, dict) or data.get("tool") != TOOL or data.get("schema_version") != 1:
        raise DiffError("%s is not a self-audit report this version understands" % name)
    if not isinstance(data.get("findings"), list) or not isinstance(data.get("sources"), list):
        raise DiffError("%s is missing its findings or sources" % name)
    seen = set()
    for f in data["findings"]:
        if not isinstance(f, dict) or not isinstance(f.get("id"), str) or not isinstance(f.get("source"), str) or f["id"] in seen:
            raise DiffError("%s has a malformed or duplicate finding" % name)
        seen.add(f["id"])
    for s in data["sources"]:
        if not isinstance(s, dict) or not isinstance(s.get("id"), str) or not isinstance(s.get("status"), str):
            raise DiffError("%s has a malformed source entry" % name)
    return data


def clean(text, limit=160):
    """Report text can carry other people's data (DNS records, breach titles). Never send control characters to a terminal."""
    s = "".join(c if c.isprintable() else "?" for c in str(text))
    return s if len(s) <= limit else s[: limit - 3] + "..."


def compare(old, new):
    if (old.get("mode"), old.get("target")) != (new.get("mode"), new.get("target")):
        raise DiffError("the two reports are for different targets, so they cannot be compared")
    o = {f["id"]: f for f in old["findings"] if isinstance(f, dict) and "id" in f}
    n = {f["id"]: f for f in new["findings"] if isinstance(f, dict) and "id" in f}
    osrc = {s["id"]: s["status"] for s in old["sources"] if isinstance(s, dict)}
    nsrc = {s["id"]: s["status"] for s in new["sources"] if isinstance(s, dict)}
    ok_now = {k for k, v in nsrc.items() if v == "ok"}
    ok_before = {k for k, v in osrc.items() if v == "ok"}

    result = {"new": [], "resolved": [], "not_rechecked": [], "changed": [], "sources": []}
    for fid in sorted(n):
        if fid not in o:
            result["new"].append((n[fid], n[fid].get("source") not in ok_before))
        elif o[fid].get("severity") != n[fid].get("severity"):
            result["changed"].append((o[fid], n[fid]))
    for fid in sorted(o):
        if fid not in n:
            (result["resolved"] if o[fid].get("source") in ok_now else result["not_rechecked"]).append(o[fid])
    for sid in sorted(set(osrc) | set(nsrc)):
        if osrc.get(sid) != nsrc.get(sid):
            result["sources"].append((sid, osrc.get(sid, "absent"), nsrc.get(sid, "absent")))
    return result


def _order(f):
    sev = f.get("severity")
    return (SEVERITIES.index(sev) if sev in SEVERITIES else len(SEVERITIES), f.get("id", ""))


def render(old, new, res):
    L = ["Comparing %s (%s) with %s (%s)" % (clean(old.get("run_at")), clean(old.get("tool_version")), clean(new.get("run_at")), clean(new.get("tool_version")))]
    if res["sources"]:
        L += ["", "Source status changes:"] + ["  %s: %s -> %s" % (clean(s), clean(a), clean(b)) for s, a, b in res["sources"]]
    L += ["", "New findings (%d):" % len(res["new"])]
    for f, unseen in sorted(res["new"], key=lambda t: _order(t[0])):
        L.append("  [%s] %s: %s%s" % (clean(f.get("severity")), clean(f.get("id")), clean(f.get("title")),
                                       "  (its source did not run in full last time, so this may not be new)" if unseen else ""))
    L += ["", "Resolved (%d):" % len(res["resolved"])]
    L += ["  [%s] %s: %s" % (clean(f.get("severity")), clean(f.get("id")), clean(f.get("title"))) for f in sorted(res["resolved"], key=_order)]
    if res["not_rechecked"]:
        L += ["", "Not rechecked (%d): the source did not run in full this time, so these are NOT confirmed fixed:" % len(res["not_rechecked"])]
        L += ["  [%s] %s: %s" % (clean(f.get("severity")), clean(f.get("id")), clean(f.get("title"))) for f in sorted(res["not_rechecked"], key=_order)]
    if res["changed"]:
        L += ["", "Severity changed (%d):" % len(res["changed"])]
        L += ["  %s: %s -> %s" % (clean(b.get("id")), clean(a.get("severity")), clean(b.get("severity"))) for a, b in res["changed"]]
    return L


def worst_new(res, threshold):
    """True if any new finding is at or above the threshold severity."""
    cut = SEVERITIES.index(threshold)
    return any(f.get("severity") in SEVERITIES and SEVERITIES.index(f["severity"]) <= cut for f, _ in res["new"])
