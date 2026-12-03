"""Person mode: the gate, the three sources, and the report. No test touches the network."""
import argparse
import hashlib
import json

import pytest

from osintguide.selfaudit import cli, engine, gates, htmlreport, net, report
from osintguide.selfaudit.findings import SourceResult
from osintguide.selfaudit.sources import github, gravatar, hibp
from test_selfaudit_sources import Fake, ids

EMAIL = "jane.doe@example.com"
KEY = "0123456789abcdef0123456789abcdef"
HIBP_URL = "https://haveibeenpwned.com/api/v3/breachedaccount/"
OPTS = {"hibp_key": KEY, "username": "janedoe"}


def person_args(tmp_path, **kw):
    ns = dict(email=EMAIL, username="janedoe", run=True, skip=[], out=str(tmp_path), html=False, no_redact=False)
    ns.update(kw)
    return argparse.Namespace(**ns)


def answers(*texts):
    it = iter(texts)
    return lambda prompt: next(it)


# ---- input validation -------------------------------------------------------

@pytest.mark.parametrize("bad", ["", "a@b", "a b@example.com", "a@example.com, b@example.com", "a@example.com;b@example.com", "Jane <a@example.com>",
                                 '"a"@example.com', "a@@example.com", "@example.com", ".a@example.com", "a..b@example.com", "a@1.2.3.4", "a@localhost", "jane"])
def test_bad_emails_are_refused(bad):
    with pytest.raises(gates.GateError):
        gates.normalize_email(bad)


def test_email_is_lowercased_and_trimmed():
    assert gates.normalize_email("  Jane.Doe+tag@Example.COM ") == "jane.doe+tag@example.com"


@pytest.mark.parametrize("bad", ["", "-a", "a-", "a--b", "a b", "a/b", "a" * 40, "ja@ne", "../x"])
def test_bad_usernames_are_refused(bad):
    with pytest.raises(gates.GateError):
        gates.normalize_username(bad)


@pytest.mark.parametrize("flag", ["--name", "--phone", "--address", "--full-name", "--verify-token", "--skip-confirmation", "--yes"])
def test_person_mode_has_no_name_phone_address_or_bypass_options(flag):
    parser = argparse.ArgumentParser()
    cli.add_parser(parser.add_subparsers(dest="cmd"))
    with pytest.raises(SystemExit):
        parser.parse_args(["self-audit", "person", "--email", EMAIL, flag, "x"])


def test_the_person_parser_takes_one_email_and_one_username():
    parser = argparse.ArgumentParser()
    cli.add_parser(parser.add_subparsers(dest="cmd"))
    a = parser.parse_args(["self-audit", "person", "--email", EMAIL, "--username", "janedoe"])
    assert a.email == EMAIL and a.username == "janedoe"
    with pytest.raises(SystemExit):
        parser.parse_args(["self-audit", "person"])  # --email is required


# ---- the gate ---------------------------------------------------------------

def test_gate_needs_yes_and_a_matching_retype():
    out = []
    conf = gates.confirm_person_interactive(EMAIL, "janedoe", answers("yes", EMAIL.upper()), True, out.append)
    assert conf.mode == "person" and conf.target == EMAIL and conf.details == {"username": "janedoe"} and conf.method == "attest+retype"
    assert "YOUR OWN" in out[0] and EMAIL in out[0]


@pytest.mark.parametrize("replies", [("no", EMAIL), ("", EMAIL), ("y", EMAIL), ("yes", "other@example.com"), ("yes", ""), ("yes", "not an email")])
def test_gate_refuses_a_wrong_answer(replies):
    with pytest.raises(gates.GateError):
        gates.confirm_person_interactive(EMAIL, None, answers(*replies), True, lambda *_: None)


def test_gate_refuses_without_a_terminal():
    with pytest.raises(gates.GateError, match="unattended"):
        gates.confirm_person_interactive(EMAIL, None, answers("yes", EMAIL), False, lambda *_: None)


def test_confirmation_details_cannot_be_changed():
    conf = gates.confirm_person_interactive(EMAIL, "janedoe", answers("yes", EMAIL), True, lambda *_: None)
    conf.details["username"] = "someone-else"  # edits a copy
    assert conf.details == {"username": "janedoe"}
    with pytest.raises(gates.GateError):
        conf.details = {}
    with pytest.raises(gates.GateError):
        gates.Confirmation("person", EMAIL, "x", {"username": "a"})  # cannot be minted outside a gate


def test_the_username_comes_from_the_gate_not_from_the_caller():
    seen = {}

    class Src:
        ID = "probe"
        MODE = "person"

        @staticmethod
        def run(target, transport, options):
            seen.update(target=target, username=options.get("username"))
            return SourceResult("probe", "ok")

    conf = gates.confirm_person_interactive(EMAIL, "janedoe", answers("yes", EMAIL), True, lambda *_: None)
    engine.run_audit(conf, Fake(), [Src], {"username": "attacker-supplied"})
    assert seen == {"target": EMAIL, "username": "janedoe"}


def test_failed_gate_makes_zero_requests(tmp_path):
    fake = Fake()
    rc = cli.cmd_person(person_args(tmp_path), input_fn=answers("yes", "wrong@example.com"), is_tty=True, transport=fake, out=lambda *_: None)
    assert rc == 2 and fake.log == [] and not list(tmp_path.iterdir())


def test_plan_without_run_makes_zero_requests_and_says_what_it_will_not_do(tmp_path, monkeypatch):
    monkeypatch.setenv("HIBP_API_KEY", KEY)
    fake, lines = Fake(), []
    assert cli.cmd_person(person_args(tmp_path, run=False), transport=fake, out=lines.append) == 0
    text = "\n".join(lines)
    assert fake.log == [] and not list(tmp_path.iterdir())
    assert "no unattended mode" in text and "does not search by name, phone number or address" in text
    assert "haveibeenpwned.com" in text and "api.gravatar.com" in text and "api.github.com" in text


def test_invalid_email_or_username_exits_before_anything(tmp_path):
    for kw in ({"email": "a@b"}, {"username": "-bad"}):
        assert cli.cmd_person(person_args(tmp_path, **kw), input_fn=answers(), is_tty=True, transport=Fake(), out=lambda *_: None) == 2


# ---- HIBP -------------------------------------------------------------------

BREACHES = [
    {"Name": "Adobe", "Title": "Adobe", "BreachDate": "2013-10-04", "DataClasses": ["Email addresses", "Password hints", "Passwords"], "IsVerified": True},
    {"Name": "Dropbox", "Title": "Dropbox", "BreachDate": "2012-07-01", "DataClasses": ["Email addresses", "Passwords"], "IsVerified": True},
    {"Name": "Forum", "Title": "Some Forum", "BreachDate": "2020-01-01", "DataClasses": ["Email addresses", "IP addresses"], "IsVerified": False},
    {"Name": "Newsletter", "Title": "Newsletter", "BreachDate": "2021-01-01", "DataClasses": ["Email addresses"], "IsSpamList": True},
]


def test_hibp_without_a_key_is_skipped_and_asks_nothing():
    fake = Fake()
    res = hibp.run(EMAIL, fake, {})
    assert res.status == "skipped" and fake.log == [] and res.attribution == ""


def test_hibp_breaches_severity_and_attribution():
    fake = Fake({HIBP_URL: BREACHES})
    res = hibp.run(EMAIL, fake, OPTS)
    sev = {f.id: f.severity for f in res.findings}
    assert res.status == "ok" and sev == {"hibp.breach:Adobe": "high", "hibp.breach:Dropbox": "high", "hibp.breach:Forum": "medium", "hibp.breach:Newsletter": "low"}
    assert "haveibeenpwned.com" in res.attribution and "CC BY 4.0" in res.attribution
    assert fake.headers[0]["hibp-api-key"] == KEY
    assert "jane.doe%40example.com" in fake.log[0] and "@" not in fake.log[0]  # percent-encoded in the URL


def test_hibp_404_is_info_and_not_a_promise():
    res = hibp.run(EMAIL, Fake({HIBP_URL: 404}), OPTS)
    assert ids(res) == {"hibp.none"} and "does not promise" in res.findings[0].fix


@pytest.mark.parametrize("code", [400, 401, 403, 429])
def test_hibp_problems_are_errors_not_clean(code):
    res = hibp.run(EMAIL, Fake({HIBP_URL: code}), OPTS)
    assert res.status == "error" and not res.findings and res.attribution == ""


@pytest.mark.parametrize("body", [{}, [{}], ["x"], {"Name": "x"}])
def test_hibp_wrong_shape_is_an_error(body):
    assert hibp.run(EMAIL, Fake({HIBP_URL: (200, body)}), OPTS).status == "error"


def test_hibp_never_names_a_sensitive_breach():
    res = hibp.run(EMAIL, Fake({HIBP_URL: [{"Name": "SecretSite", "Title": "Secret Site", "DataClasses": ["Passwords"], "IsSensitive": True}]}), OPTS)
    assert "Secret" not in json.dumps([f.__dict__ for f in res.findings]) and ids(res) == {"hibp.sensitive:1"}


def test_hibp_key_is_never_in_the_findings():
    res = hibp.run(EMAIL, Fake({HIBP_URL: BREACHES}), OPTS)
    assert KEY not in json.dumps(res.__dict__, default=lambda o: o.__dict__)


# ---- Gravatar ---------------------------------------------------------------

GV = "https://api.gravatar.com/v3/profiles/"


def test_gravatar_sends_only_a_hash():
    fake = Fake({GV: (404, {"error": "Profile not found", "code": "profile_not_found"})})
    res = gravatar.run("  Jane.Doe@Example.com ", fake, {})
    want = hashlib.sha256(EMAIL.encode()).hexdigest()
    assert fake.log == [GV + want] and ids(res) == {"gravatar.none"}
    assert "@" not in fake.log[0] and "example" not in fake.log[0]


def test_gravatar_profile_lists_what_a_stranger_sees():
    prof = {"hash": "h", "display_name": "Jane", "location": "Leeds", "job_title": "Engineer", "company": "", "verified_accounts": [{"service_label": "GitHub", "url": "https://x"}]}
    res = gravatar.run(EMAIL, Fake({GV: prof}), {})
    f = res.findings[0]
    assert f.id == "gravatar.profile.public" and f.severity == "low"
    assert f.evidence == {"fields_shown": ["display_name", "location", "job_title"], "linked_accounts": ["GitHub"]}


def test_gravatar_name_only_is_info():
    res = gravatar.run(EMAIL, Fake({GV: {"hash": "h", "display_name": "Jane"}}), {})
    assert res.findings[0].severity == "info"


def test_gravatar_gateway_404_page_is_not_proof_of_no_profile():
    assert gravatar.run(EMAIL, Fake({GV: 404}), {}).status == "error"
    assert gravatar.run(EMAIL, Fake({GV: 429}), {}).status == "error"
    assert gravatar.run(EMAIL, Fake({GV: (200, {})}), {}).status == "error"


# ---- GitHub -----------------------------------------------------------------

GU = "https://api.github.com/users/"
GS = "https://api.github.com/search/commits"
PROFILE = {"login": "janedoe", "name": "Jane Doe", "company": "Acme", "location": "Leeds", "blog": "", "bio": None, "email": None, "public_repos": 12}


def gh(user=PROFILE, search=None):
    return Fake({GU: user, GS: search if search is not None else {"total_count": 0, "incomplete_results": False, "items": []}})


def test_github_profile_and_clean_search():
    res = github.run(EMAIL, gh(), OPTS)
    assert res.status == "ok" and ids(res) == {"github.profile.public", "github.commits.none"}
    prof = [f for f in res.findings if f.id == "github.profile.public"][0]
    assert prof.evidence["fields_shown"] == ["name", "company", "location"] and prof.severity == "low"


def test_github_public_email_and_commits_are_medium():
    search = {"total_count": 3, "incomplete_results": False, "items": [{"repository": {"full_name": "janedoe/site"}}, {"repository": {"full_name": "janedoe/site"}}, {"repository": {"full_name": "acme/app"}}]}
    res = github.run(EMAIL, gh(dict(PROFILE, email=EMAIL), search), OPTS)
    f = {x.id: x for x in res.findings}
    assert f["github.profile.email"].severity == "medium" and f["github.profile.email"].evidence["email"] == EMAIL
    assert f["github.commits.email"].severity == "medium" and f["github.commits.email"].evidence == {"count": 3, "repositories": ["acme/app", "janedoe/site"]}


def test_github_sends_no_token_and_one_search_one_profile():
    fake = gh()
    github.run(EMAIL, fake, dict(OPTS, github_token="ghp_secret"))
    assert all("Authorization" not in (h or {}) for h in fake.headers) and len(fake.log) == 2
    assert "author-email%3Ajane.doe%40example.com" in fake.log[1] and fake.log[0].endswith("/users/janedoe")


def test_github_without_a_username_only_searches_commits():
    fake = gh()
    res = github.run(EMAIL, fake, {"username": None})
    assert len(fake.log) == 1 and ids(res) == {"github.commits.none"}


def test_github_unknown_user():
    res = github.run(EMAIL, gh((404, {"message": "Not Found"})), OPTS)
    assert "github.profile.not-found" in ids(res) and res.status == "ok"


@pytest.mark.parametrize("code", [403, 429, 500, 422])
def test_github_search_failure_is_partial_not_clean(code):
    res = github.run(EMAIL, gh(search=code), OPTS)
    assert res.status == "partial" and "github.commits.none" not in ids(res)


def test_github_both_failing_is_an_error():
    assert github.run(EMAIL, Fake({GU: 403, GS: 403}), OPTS).status == "error"


def test_github_incomplete_search_is_partial():
    res = github.run(EMAIL, gh(search={"total_count": 0, "incomplete_results": True, "items": []}), OPTS)
    assert res.status == "partial" and "incomplete" in res.reason


# ---- the report -------------------------------------------------------------

def run_person(tmp_path, fake, **kw):
    lines = []
    rc = cli.cmd_person(person_args(tmp_path, **kw), input_fn=answers("yes", EMAIL), is_tty=True, transport=fake, out=lines.append)
    return rc, lines


def full_fake():
    return Fake({HIBP_URL: BREACHES, GV: (404, {"code": "profile_not_found"}), GU: PROFILE,
                 GS: {"total_count": 0, "incomplete_results": False, "items": []}})


def test_end_to_end_report_is_redacted_credits_hibp_and_hides_the_address(tmp_path, monkeypatch):
    monkeypatch.setenv("HIBP_API_KEY", KEY)
    rc, lines = run_person(tmp_path, full_fake(), html=True)
    assert rc == 0
    files = sorted(p.name for p in tmp_path.iterdir())
    assert len(files) == 3 and all(n.startswith("self-audit-person-") for n in files)
    assert not any("jane" in n or "example" in n for n in files)
    for p in tmp_path.iterdir():
        text = p.read_text(encoding="utf-8")
        assert EMAIL not in text and KEY not in text, p.name
        assert "haveibeenpwned.com" in text, p.name
        assert "Data sources" in text or p.suffix == ".json"
    rep = json.loads(next(tmp_path.glob("*.json")).read_text(encoding="utf-8"))
    assert rep["mode"] == "person" and rep["target"] == "j***@example.com" and rep["confirmed_by"] == "attest+retype"
    assert rep["attributions"] and {s["id"] for s in rep["sources"]} == {"hibp", "gravatar", "github"}


def test_the_address_in_the_request_log_is_masked_like_any_other(tmp_path, monkeypatch):
    monkeypatch.setenv("HIBP_API_KEY", KEY)
    t = net.Transport()
    with pytest.raises(AssertionError):  # the socket guard stops the real request after the log line is written
        t.http_get("https://haveibeenpwned.com/api/v3/breachedaccount/jane.doe%40example.com?truncateResponse=false")
    assert t.log == ["https GET haveibeenpwned.com/api/v3/breachedaccount/j***@example.com"]
    rep = report.build_report("person", EMAIL, "attest+retype", [SourceResult("hibp", "ok")], t.log, "0.4.0", "2026-12-02T10:00Z")
    assert "jane.doe@example.com" not in json.dumps(rep) and "j***@example.com" in json.dumps(rep)


def test_no_attribution_when_hibp_did_not_run(tmp_path):
    rc, _ = run_person(tmp_path, full_fake())  # no key in the environment: hibp is skipped
    rep = json.loads(next(tmp_path.glob("*.json")).read_text(encoding="utf-8"))
    assert {s["id"]: s["status"] for s in rep["sources"]}["hibp"] == "skipped" and rep["attributions"] == []
    assert "Data sources" not in next(tmp_path.glob("*.md")).read_text(encoding="utf-8")


def test_two_addresses_with_the_same_masked_form_get_different_file_names(tmp_path):
    for e in ("jane.doe@example.com", "jack.black@example.com"):
        cli.cmd_person(person_args(tmp_path, email=e), input_fn=answers("yes", e), is_tty=True, transport=full_fake(), out=lambda *_: None)
    assert len(list(tmp_path.glob("*.json"))) == 2


def test_skipped_person_source_stays_in_the_report(tmp_path):
    run_person(tmp_path, full_fake(), skip=["gravatar", "github"])
    rep = json.loads(next(tmp_path.glob("*.json")).read_text(encoding="utf-8"))
    st = {s["id"]: s["status"] for s in rep["sources"]}
    assert st["gravatar"] == "skipped" and st["github"] == "skipped"


def test_html_page_credits_the_data_source():
    rep = report.build_report("person", EMAIL, "attest+retype", [SourceResult("hibp", "ok", attribution=hibp.ATTRIBUTION)], [], "0.4.0", "2026-12-02T10:00Z")
    page = htmlreport.to_html(rep)
    assert "Data sources" in page and "Have I Been Pwned" in page and "(person)" in page


# ---- review fixes -----------------------------------------------------------

@pytest.mark.parametrize("bad", ["a\n@example.com", "a@example.com\n.evil.com", "a@exam\nple.com", "a\t@example.com", "a\x00@example.com", "a@example.com\r\nbcc:x@y.com"])
def test_embedded_newlines_and_controls_are_refused_in_emails(bad):
    with pytest.raises(gates.GateError):
        gates.normalize_email(bad)


@pytest.mark.parametrize("bad", ["example.com\n.evil.com", "ex\nample.com", "example.com\r\nx.org", "exa\tmple.com"])
def test_embedded_newlines_are_refused_in_domains_too(bad):
    with pytest.raises(gates.GateError):
        gates.normalize_domain(bad)


@pytest.mark.parametrize("bad", ["jane\ndoe", "janeKoe", "jäne"])
def test_usernames_are_ascii_only_and_single_line(bad):
    with pytest.raises(gates.GateError):
        gates.normalize_username(bad)


def test_end_of_input_at_a_prompt_is_a_clean_cancellation():
    def eof(prompt):
        raise EOFError

    with pytest.raises(gates.GateError, match="cancelled"):
        gates.confirm_person_interactive(EMAIL, None, eof, True, lambda *_: None)
    with pytest.raises(gates.GateError, match="cancelled"):
        gates.confirm_org_interactive("example.com", eof, True, lambda *_: None)


def test_person_mode_needs_a_terminal_on_output_as_well(tmp_path, monkeypatch):
    import sys
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)
    fake = Fake()
    rc = cli.cmd_person(person_args(tmp_path), input_fn=answers("yes", EMAIL), transport=fake, out=lambda *_: None)
    assert rc == 2 and fake.log == []


def test_a_source_only_runs_in_its_own_mode():
    org = gates.confirm_org_interactive("example.com", lambda p: "example.com", True, lambda *_: None)
    person = gates.confirm_person_interactive(EMAIL, "janedoe", answers("yes", EMAIL), True, lambda *_: None)
    fake = Fake()
    with pytest.raises(gates.GateError, match="cannot run in org mode"):
        engine.run_audit(org, fake, [github, hibp, gravatar], {"username": "victim", "hibp_key": KEY})
    with pytest.raises(gates.GateError, match="cannot run in person mode"):
        from osintguide.selfaudit.sources import dns as dns_source
        engine.run_audit(person, fake, [dns_source], {})
    assert fake.log == []


def test_a_caller_cannot_supply_the_username():
    seen = []

    class Src:
        ID, MODE = "probe", "org"

        @staticmethod
        def run(target, transport, options):
            seen.append(options.get("username"))
            return SourceResult("probe", "ok")

    org = gates.confirm_org_interactive("example.com", lambda p: "example.com", True, lambda *_: None)
    engine.run_audit(org, Fake(), [Src], {"username": "victim"})
    assert seen == [None]


def test_incomplete_or_undescribed_commit_search_never_says_none_found():
    for body in ({"total_count": 0, "incomplete_results": True, "items": []}, {"total_count": 0}, {"total_count": 0, "incomplete_results": False}):
        res = github.run(EMAIL, gh(search=body), OPTS)
        assert res.status == "partial" and "github.commits.none" not in ids(res), body


def test_incomplete_search_with_hits_still_reports_them_as_partial():
    res = github.run(EMAIL, gh(search={"total_count": 2, "incomplete_results": True, "items": [{"repository": {"full_name": "a/b"}}]}), OPTS)
    assert res.status == "partial" and "github.commits.email" in ids(res)


def test_a_404_must_look_like_the_services_own_error():
    res = github.run(EMAIL, gh((404, {"unrelated": 1})), OPTS)
    assert "github.profile.not-found" not in ids(res) and res.status == "partial"
    assert "github.profile.not-found" in ids(github.run(EMAIL, gh((404, {"message": "Not Found"})), OPTS))
    assert gravatar.run(EMAIL, Fake({GV: (404, {})}), {}).status == "error"
    assert gravatar.run(EMAIL, Fake({GV: (404, {"message": "No profile found"})}), {}).status == "ok"


def test_hibp_404_with_a_web_page_is_not_a_clean_result():
    class Page(Fake):
        def http_get(self, url, headers=None):
            from osintguide.selfaudit.net import HttpAnswer
            return HttpAnswer(404, b"<html>Bad gateway</html>", {})

    assert hibp.run(EMAIL, Page(), OPTS).status == "error"
    assert ids(hibp.run(EMAIL, Fake({HIBP_URL: 404}), OPTS)) == {"hibp.none"}  # empty body, as HIBP sends
    assert hibp.run(EMAIL, Fake({HIBP_URL: (404, {"statusCode": 404})}), OPTS).status == "error"  # a JSON error is not that answer


def test_html_links_only_to_the_hibp_credit():
    rep = report.build_report("person", EMAIL, "attest+retype", [SourceResult("hibp", "ok", attribution=hibp.ATTRIBUTION)], [], "0.4.0", "2026-12-02T10:00Z")
    page = htmlreport.to_html(rep)
    assert page.count("<a ") == 1 and '<a href="https://haveibeenpwned.com" rel="noopener noreferrer">' in page
    evil = report.build_report("person", EMAIL, "attest+retype", [SourceResult("hibp", "ok", attribution='<a href="https://evil">x</a> https://haveibeenpwned.com')], [], "0.4.0", "x")
    p = htmlreport.to_html(evil)
    assert "https://evil" not in p.replace("&lt;a href=&quot;https://evil&quot;", "") and p.count("<a ") == 1
