"""Report building. Output is deterministic (sorted, no volatile fields except the header time) so runs can be diffed."""
from __future__ import annotations

import json
import re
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
        "findings": findings,
    }
    return redact_obj(rep) if redact else rep


def to_markdown(rep):
    L = ["# Exposure check: %s (%s)" % (rep["target"], "organization" if rep["mode"] == "org" else "person"), ""]
    L.append("Run %s · tool %s · %s" % (rep["run_at"], rep["tool_version"], "redacted" if rep["redacted"] else "NOT redacted"))
    L += ["", "| Source | Status |", "|---|---|"]
    for s in rep["sources"]:
        L.append("| %s | %s |" % (s["id"], s["status"] + (": " + s["reason"] if s["reason"] else "")))
    if any(s["status"] != "ok" for s in rep["sources"]):
        L += ["", "A source that did not run (skipped or error) proves nothing: its absence is not a clean result."]
    L += ["", "## Findings", ""]
    if not rep["findings"]:
        L.append("None.")
    for f in rep["findings"]:
        L.append("- [%s] `%s`: %s" % (f["severity"], f["id"], f["title"]))
        for k, v in sorted(f["evidence"].items()):
            L.append("  - %s: %s" % (k, json.dumps(v, ensure_ascii=False) if not isinstance(v, str) else v))
        if f["fix"]:
            L.append("  - fix: %s" % f["fix"])
    L += ["", "## What was contacted", ""] + ["- %s" % c for c in rep["contacted"]]
    L.append("")
    return "\n".join(L)


def write_report(rep, out_dir):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stem = "self-audit-%s-%s" % (rep["mode"], re.sub(r"[^a-z0-9.-]", "_", rep["target"].lower()))
    md, js = out / (stem + ".md"), out / (stem + ".json")
    md.write_text(to_markdown(rep), encoding="utf-8", newline="\n")
    js.write_text(json.dumps(rep, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    return md, js
