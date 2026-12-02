"""GitHub, as a stranger sees it: your public profile, and public commits that carry your email address.

No token is sent on purpose. With a token, commit search would also return private repositories you can read and
report them as public. Without one, the answer is what anyone could find. The unauthenticated search limit is
10 requests a minute and this source makes one search and one profile request.
Commit search only covers each repository's default branch, so a count is a minimum.
"""
from __future__ import annotations

from urllib.parse import quote

from ..findings import Finding, SourceResult
from ..net import NetworkRefused
from ._util import failed, get_json

ID = "github"
MODE = "person"
HEADERS = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
_PROFILE_FIELDS = ("name", "company", "location", "blog", "bio", "twitter_username")
_STATUS = {403: "rate limited or refused", 429: "rate limited"}


def plan(email, options):
    lines = ["HTTPS api.github.com /search/commits?q=author-email:<your email address>  (public commits only, no token sent)"]
    lines.insert(0, ("HTTPS api.github.com /users/%s" % options["username"]) if options.get("username") else "(no username given: the profile check is left out)")
    return lines


def run(email, transport, options):
    username = options.get("username")
    found, problems = [], []

    def F(fid, severity, title, evidence=None, fix=""):
        found.append(Finding(fid, ID, severity, title, evidence or {}, fix))

    if username:
        try:
            st, data = get_json(transport, "https://api.github.com/users/" + quote(username, safe=""), HEADERS)
        except NetworkRefused as e:
            st, data = None, None
            problems.append("profile lookup failed (%s)" % failed(e))
        if st == 404 and isinstance(data, dict) and "message" in data:  # GitHub's own JSON error, not a gateway page
            F("github.profile.not-found", "info", "No GitHub account has this username")
        elif st in _STATUS:
            problems.append("profile lookup: %s (HTTP %d)" % (_STATUS[st], st))
        elif st is not None and (st != 200 or not isinstance(data, dict) or "login" not in data):
            problems.append("profile lookup gave no usable answer (HTTP %s)" % st)
        elif st is not None:
            shown = [f for f in _PROFILE_FIELDS if data.get(f)]
            ev = {"fields_shown": shown, "public_repos": data.get("public_repos")}
            F("github.profile.public", "low" if shown else "info", "Your public GitHub profile shows %s" % (", ".join(shown) if shown else "no personal fields"), ev,
              "Remove details you do not want strangers to see in Settings, Public profile.")
            if data.get("email"):
                F("github.profile.email", "medium", "Your GitHub profile shows an email address", {"email": str(data["email"])},
                  "Clear the public email in Settings, Public profile.")

    url = "https://api.github.com/search/commits?q=%s&per_page=10" % quote("author-email:" + email, safe="")
    try:
        st, data = get_json(transport, url, HEADERS)
    except NetworkRefused as e:
        st, data = None, None
        problems.append("commit search failed (%s)" % failed(e))
    if st in _STATUS:
        problems.append("commit search: %s (HTTP %d)" % (_STATUS[st], st))
    elif st is not None and (st != 200 or not isinstance(data, dict) or not isinstance(data.get("total_count"), int)):
        problems.append("commit search gave no usable answer (HTTP %s)" % st)
    elif st is not None:
        complete = data.get("incomplete_results") is False and isinstance(data.get("items"), list)
        if not complete:
            problems.append("the commit search was incomplete or not fully described, so it cannot show that nothing was found")
        n = data["total_count"]
        if n:
            repos = sorted({str((i.get("repository") or {}).get("full_name")) for i in data.get("items") or [] if isinstance(i, dict) and (i.get("repository") or {}).get("full_name")})
            F("github.commits.email", "medium", "Your email address is on public commits (at least %d)" % n, {"count": n, "repositories": repos},
              "Use your GitHub no-reply address for commits (Settings, Emails, keep my email private), and set it with `git config user.email`. Commits already made keep the old address.")
        elif complete:
            F("github.commits.none", "info", "No public commit on a default branch carries this address",
              {}, "Commits on other branches or in forks are not searched, so this is not proof there are none.")

    if problems:
        return SourceResult(ID, "partial" if found else "error", "; ".join(problems), found)
    return SourceResult(ID, "ok", findings=found)
