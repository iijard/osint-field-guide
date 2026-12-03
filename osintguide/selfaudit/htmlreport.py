"""A single self-contained HTML page made from the report data, with no JavaScript and no outside requests.

Everything comes from the (already redacted) report dictionary and is escaped. The page carries a Content
Security Policy that blocks scripts, images, fonts, frames and network calls, so even a value that slipped
through escaping could not run or phone home. The severity filter is plain CSS (radio buttons).
"""
from __future__ import annotations

import html
import json

from .findings import SEVERITIES

CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"

_CSS = """
:root{--bg:#fff;--fg:#1c1f24;--mut:#5b6572;--line:#d9dee5;--card:#f6f8fa;--high:#b42318;--medium:#b54708;--low:#175cd3;--info:#475467;--ok:#067647}
@media (prefers-color-scheme:dark){:root{--bg:#14171c;--fg:#e6e9ee;--mut:#9aa4b2;--line:#2b323c;--card:#1b2027;--high:#ff8a80;--medium:#ffb86b;--low:#7db3ff;--info:#a4adba;--ok:#5fd39a}}
*{box-sizing:border-box}body{margin:0;padding:1.25rem 1rem 3rem;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:60rem;margin:0 auto}h1{font-size:1.4rem;margin:0 0 .25rem}h2{font-size:1.1rem;margin:2rem 0 .6rem}
.meta{color:var(--mut);margin:0 0 1rem}.warn{border:1px solid var(--medium);border-radius:6px;padding:.6rem .8rem;margin:1rem 0}
.counts{display:flex;flex-wrap:wrap;gap:.5rem;margin:1rem 0}.count{border:1px solid var(--line);background:var(--card);border-radius:6px;padding:.4rem .8rem}
.count b{font-size:1.2rem;display:block}.tablewrap{overflow-x:auto}table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:.4rem .6rem;border-bottom:1px solid var(--line);vertical-align:top}
.badge{display:inline-block;border:1px solid currentColor;border-radius:99px;padding:0 .55rem;font-size:.8rem;font-weight:600;white-space:nowrap}
.s-manual{color:var(--info)}.s-ok{color:var(--ok)}.s-partial,.s-skipped,.s-error{color:var(--medium)}.s-error{color:var(--high)}
.v-high{color:var(--high)}.v-medium{color:var(--medium)}.v-low{color:var(--low)}.v-info{color:var(--info)}
ol.first{padding-left:1.2rem}ol.first li{margin:.5rem 0}code{font:13px ui-monospace,Menlo,Consolas,monospace;background:var(--card);padding:.05rem .3rem;border-radius:4px;word-break:break-word}
.filter{display:flex;flex-wrap:wrap;gap:.4rem;margin:.5rem 0 1rem;position:relative}.filter input{position:absolute;opacity:0;pointer-events:none}.filter .list{flex-basis:100%;margin-top:.4rem}
.filter label{border:1px solid var(--line);border-radius:99px;padding:.15rem .8rem;cursor:pointer;background:var(--card)}
.filter input:checked+label{border-color:var(--fg);font-weight:600}.filter input:focus-visible+label{outline:2px solid var(--low)}
details.f{border:1px solid var(--line);border-radius:6px;margin:.4rem 0;background:var(--card)}details.f summary{cursor:pointer;padding:.5rem .7rem}
details.f .body{padding:0 .8rem .7rem}.body dl{margin:.3rem 0;display:grid;grid-template-columns:max-content 1fr;gap:.2rem .8rem}.body dt{color:var(--mut)}.body dd{margin:0}
.fixline{margin:.5rem 0 0}.fid{color:var(--mut);font-size:.8rem}
#f-high:checked~.list .f:not(.sev-high),#f-medium:checked~.list .f:not(.sev-medium),#f-low:checked~.list .f:not(.sev-low),#f-info:checked~.list .f:not(.sev-info){display:none}
@media print{details.f{break-inside:avoid}.filter label{display:none}}
"""


def _e(value) -> str:
    return html.escape(str(value), quote=True)


_HIBP = "https://haveibeenpwned.com"


def _credit(text) -> str:
    """Escape the credit line. Have I Been Pwned's licence asks for a visible link back, so its fixed address becomes
    the page's only link; no other text can become one."""
    esc = _e(text)
    return esc.replace(_e(_HIBP), '<a href="%s" rel="noopener noreferrer">%s</a>' % (_HIBP, _e(_HIBP)), 1)


def _ev(value) -> str:
    if isinstance(value, str):
        s = value
    else:
        s = json.dumps(value, ensure_ascii=False)
    return "<code>%s</code>" % _e(" ".join(s.split()))


def to_html(rep) -> str:
    sev_counts = {s: 0 for s in SEVERITIES}
    for f in rep["findings"]:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1
    target = rep["target"]
    kind = "organization" if rep["mode"] == "org" else "person"
    out = ["<!doctype html>", '<html lang="en"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width,initial-scale=1">',
           '<meta http-equiv="Content-Security-Policy" content="%s">' % _e(CSP),
           '<meta name="color-scheme" content="light dark">',
           "<title>Exposure check: %s</title>" % _e(target), "<style>%s</style></head><body><main>" % _CSS,
           "<h1>Exposure check: %s (%s)</h1>" % (_e(target), kind),
           '<p class="meta">Run %s · tool %s · %s · confirmed by %s</p>' % (
               _e(rep["run_at"]), _e(rep["tool_version"]), "redacted" if rep["redacted"] else "NOT redacted", _e(rep["confirmed_by"]))]

    bad = [s for s in rep["sources"] if s["status"] not in ("ok", "manual")]
    manual = [s for s in rep["sources"] if s["status"] == "manual"]
    if bad:
        out.append('<div class="warn"><b>Not every source ran in full.</b> A source that was partial, skipped or failed proves '
                   "nothing about what it missed. That is not a clean result.</div>")

    if manual:
        out.append('<div class="warn"><b>Some steps are yours.</b> A source marked manual only prepared links for you to open. Nothing was checked for you.</div>')

    out.append('<div class="counts">')
    for s in SEVERITIES:
        out.append('<div class="count v-%s"><b>%d</b>%s</div>' % (s, sev_counts.get(s, 0), s))
    out.append("</div>")

    out.append("<h2>Sources</h2>")
    out.append('<div class="tablewrap"><table><thead><tr><th>Source</th><th>Status</th><th>Note</th></tr></thead><tbody>')
    for s in rep["sources"]:
        out.append('<tr><td>%s</td><td><span class="badge s-%s">%s</span></td><td>%s</td></tr>' % (_e(s["id"]), _e(s["status"]), _e(s["status"]), _e(s["reason"])))
    out.append("</tbody></table></div>")

    first = [f for f in rep["findings"] if f["severity"] in ("high", "medium") and f["fix"]]
    out.append("<h2>Fix first</h2>")
    if first:
        out.append('<ol class="first">')
        for f in first:
            out.append('<li><span class="badge v-%s">%s</span> %s<br><span class="meta">%s</span></li>' % (_e(f["severity"]), _e(f["severity"]), _e(f["title"]), _e(f["fix"])))
        out.append("</ol>")
    else:
        out.append('<p class="meta">Nothing high or medium with a fix attached.%s</p>' % (" Some sources did not run in full, so this is not a clean result." if bad else ""))

    out.append("<h2>All findings</h2>")
    # the radios, their labels and the list are siblings, so the :checked rules in the CSS can reach the list
    out.append('<div class="filter">')
    out.append('<input type="radio" name="sev" id="f-all" checked><label for="f-all">All (%d)</label>' % len(rep["findings"]))
    for s in SEVERITIES:
        out.append('<input type="radio" name="sev" id="f-%s"><label for="f-%s">%s (%d)</label>' % (s, s, s, sev_counts.get(s, 0)))
    out.append('<div class="list">')
    if not rep["findings"]:
        out.append('<p class="meta">None.</p>')
    for f in rep["findings"]:
        out.append('<details class="f sev-%s"><summary><span class="badge v-%s">%s</span> %s <span class="fid">%s</span></summary><div class="body">' % (
            _e(f["severity"]), _e(f["severity"]), _e(f["severity"]), _e(f["title"]), _e(f["id"])))
        if f["evidence"]:
            out.append("<dl>")
            for k, v in sorted(f["evidence"].items()):
                out.append("<dt>%s</dt><dd>%s</dd>" % (_e(k), _ev(v)))
            out.append("</dl>")
        if f["fix"]:
            out.append('<p class="fixline"><b>Fix:</b> %s</p>' % _e(f["fix"]))
        out.append("</div></details>")
    out.append("</div></div>")

    out.append("<h2>What was contacted</h2><ul>")
    out += ["<li><code>%s</code></li>" % _e(c) for c in rep["contacted"]]
    out.append("</ul>")
    if rep.get("attributions"):
        out.append("<h2>Data sources</h2><ul>")
        out += ["<li>%s</li>" % _credit(a) for a in rep["attributions"]]
        out.append("</ul>")
    out.append("</main></body></html>")
    return "\n".join(out) + "\n"
