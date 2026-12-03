"""Report building. Output is deterministic (sorted, no volatile fields except the header time) so runs can be diffed."""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path

from .findings import SEVERITIES
from .redact import redact_obj

SCHEMA_VERSION = 1


def build_report(mode, target, method, results, contacted, version, when, redact=True):
    findings = []
    for r in results:
        for f in r.findings:
            findings.append({"id": f.id, "source": f.source, "severity": f.severity, "title": f.title, "evidence": f.evidence, "fix": f.fix})
    findings.sort(key=lambda f: (SEVERITIES.index(f["severity"]), f["id"]))
    rep = {
        "schema_version": SCHEMA_VERSION,
        "tool": "osint-guide self-audit",
        "tool_version": version,
        "run_at": when,
        "mode": mode,
        "target": target,
        "confirmed_by": method,
        "redacted": bool(redact),
        "sources": [{"id": r.id, "status": r.status, "reason": r.reason} for r in sorted(results, key=lambda r: r.id)],
        "contacted": sorted(set(contacted)),
        "attributions": sorted({r.attribution for r in results if r.attribution and r.status in ("ok", "partial")}),
        "findings": findings,
    }
    return redact_obj(rep) if redact else rep


def _code(value):
    """Evidence comes from other people's DNS records. Show it as inert code, never as Markdown (no links or images)."""
    s = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    return "`%s`" % " ".join(s.replace("`", "'").split())


def to_markdown(rep):
    L = ["# Exposure check: %s (%s)" % (rep["target"], "organization" if rep["mode"] == "org" else "person"), ""]
    L.append("Run %s · tool %s · %s" % (rep["run_at"], rep["tool_version"], "redacted" if rep["redacted"] else "NOT redacted"))
    L += ["", "| Source | Status |", "|---|---|"]
    for s in rep["sources"]:
        L.append("| %s | %s |" % (s["id"], s["status"] + (": " + s["reason"] if s["reason"] else "")))
    if any(s["status"] not in ("ok", "manual") for s in rep["sources"]):
        L += ["", "A source that did not fully run (partial, skipped or error) proves nothing about what it missed: that is not a clean result."]
    if any(s["status"] == "manual" for s in rep["sources"]):
        L += ["", "A source marked manual only prepared links for you to open. Nothing was checked for you."]
    L += ["", "## Findings", ""]
    if not rep["findings"]:
        L.append("None.")
    for f in rep["findings"]:
        L.append("- [%s] `%s`: %s" % (f["severity"], f["id"], f["title"]))
        for k, v in sorted(f["evidence"].items()):
            L.append("  - %s: %s" % (k, _code(v)))
        if f["fix"]:
            L.append("  - fix: %s" % f["fix"])
    L += ["", "## What was contacted", ""] + ["- %s" % c for c in rep["contacted"]]
    if rep.get("attributions"):
        L += ["", "## Data sources", ""] + ["- %s" % a for a in rep["attributions"]]
    L.append("")
    return "\n".join(L)


def _write_atomic(path, text):
    """Write to a new temporary file, then swap it in. A link or old file at the final name is replaced, never followed or truncated."""
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".part-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        os.replace(tmp, str(path))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def report_stem(rep, name_key=None):
    if rep["mode"] == "person":  # the target is an email address: keep it out of file names
        # hash the real address (the report copy may be masked, and masked copies would collide)
        return "self-audit-person-" + hashlib.sha256((name_key or rep["target"]).encode("utf-8")).hexdigest()[:8]
    dom = re.sub(r"[^a-z0-9.-]", "_", rep["target"].lower())
    if len(dom) > 120:  # keep file names under the 255-byte limit of common file systems
        dom = dom[:100] + "-" + hashlib.sha1(dom.encode(), usedforsecurity=False).hexdigest()[:8]
    return "self-audit-%s-%s" % (rep["mode"], dom)


def write_report(rep, out_dir, html_page=False, name_key=None):
    """Write the Markdown and JSON reports; with html_page also a self-contained .html page (a third path is returned)."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stem = report_stem(rep, name_key)
    md, js = out / (stem + ".md"), out / (stem + ".json")
    _write_atomic(md, to_markdown(rep))
    _write_atomic(js, json.dumps(rep, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
    page = out / (stem + ".html")
    if not html_page:
        # An older page from a previous run (possibly unredacted) must not outlive this run's reports.
        # unlink removes a link itself, never what it points to.
        page.unlink(missing_ok=True)
        return md, js
    from .htmlreport import to_html

    _write_atomic(page, to_html(rep))
    return md, js, page
