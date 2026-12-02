"""GitHub code search, as links only. This source makes NO request.

Searching code for a domain name is how leaked passwords, keys and internal host names usually turn up. GitHub's
code search needs a signed-in account, and results can hold live secrets, so the tool does not run the searches or
fetch any of that text. It writes ready-made search links for the domain owner to open while signed in.
The status is "manual": a step for a person, not a check that ran. Findings are never "clean".
"""
from __future__ import annotations

from urllib.parse import quote_plus

from ..findings import Finding, SourceResult

ID = "github-code"
MODE = "org"

# (id, what it looks for, search terms; {d} is the domain)
SEARCHES = [
    ("passwords", "the domain next to the word password", '"{d}" password'),
    ("secrets", "the domain next to the word secret", '"{d}" secret'),
    ("api-keys", "the domain next to an API key", '"{d}" api_key'),
    ("tokens", "the domain next to a token", '"{d}" token'),
    ("emails", "staff email addresses at the domain", '"@{d}"'),
    ("private-keys", "private keys that mention the domain", '"{d}" "BEGIN PRIVATE KEY"'),
    ("env-files", "environment files that mention the domain", r'path:/(^|\/)\.env$/ "{d}"'),
]


def plan(domain, options):
    return ["(no requests: this source only prepares GitHub code-search links for you to open yourself)"]


def run(domain, transport, options):
    org = options.get("github_org")
    scope = "org:%s " % org if org else ""
    found = []
    for sid, what, terms in SEARCHES:
        q = scope + terms.format(d=domain)
        url = "https://github.com/search?q=%s&type=code" % quote_plus(q)
        found.append(Finding("github-code.search:%s" % sid, ID, "info", "Search GitHub code for %s" % what, {"open": url},
                             "Open the link while signed in to GitHub. If a real secret shows up, rotate it first, then remove it from the repository. "
                             "Do not paste what you find into tickets or chat."))
    where = "inside the GitHub organization %s" % org if org else "across all of GitHub (pass --github-org NAME to limit it to your own)"
    return SourceResult(ID, "manual", "links only, nothing was searched: open the links in the findings and look %s" % where, found)
