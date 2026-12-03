"""Slice 4: GitHub code-search links (no requests) and the HIBP domain search. No test touches the network."""
import argparse
import json

import pytest

from osintguide.selfaudit import cli, engine, gates, htmlreport, report
from osintguide.selfaudit.findings import SourceResult
from osintguide.selfaudit.net import HttpAnswer, NetworkRefused
from osintguide.selfaudit.sources import githubcode, hibp_domain
from test_selfaudit_sources import Fake, ids

KEY = "0123456789abcdef0123456789abcdef"
DOM = "https://haveibeenpwned.com/api/v3/breachedDomain/"
LIST = "https://haveibeenpwned.com/api/v3/breaches"
OPTS = {"hibp_key": KEY}

BREACH_LIST = [
    {"Name": "Adobe", "Title": "Adobe", "BreachDate": "2013-10-04", "DataClasses": ["Email addresses", "Passwords"], "IsSensitive": False},
    {"Name": "Forum", "Title": "Some Forum", "BreachDate": "2020-01-01", "DataClasses": ["Email addresses", "IP addresses"], "IsSensitive": False},
    {"Name": "AdultSite", "Title": "Adult Site Name", "BreachDate": "2015-05-05", "DataClasses": ["Email addresses", "Passwords"], "IsSensitive": True},
]
ANSWER = {"alice": ["Adobe", "Forum"], "bob": ["Adobe"], "carol": ["AdultSite"]}


def fake(answer=ANSWER, listing=BREACH_LIST):
    return Fake({DOM: answer, LIST: listing})


def blob(res):
    return json.dumps([f.__dict__ for f in res.findings] + [res.reason])


# ---- GitHub code-search links ----------------------------------------------

def test_github_code_makes_no_request_and_is_manual():
    f = Fake()
    res = githubcode.run("example.com", f, {})
    assert f.log == [] and res.status == "manual" and "nothing was searched" in res.reason
    assert len(res.findings) == len(githubcode.SEARCHES) == 7 and all(x.severity == "info" for x in res.findings)


def test_github_code_links_are_well_formed_and_scoped():
    res = githubcode.run("example.com", Fake(), {})
    urls = {x.id: x.evidence["open"] for x in res.findings}
    assert urls["github-code.search:passwords"] == "https://github.com/search?q=%22example.com%22+password&type=code"
    assert urls["github-code.search:emails"] == "https://github.com/search?q=%22%40example.com%22&type=code"
    assert all(u.startswith("https://github.com/search?q=") and u.endswith("&type=code") and " " not in u for u in urls.values())
    scoped = githubcode.run("example.com", Fake(), {"github_org": "acme"})
    assert all("org%3Aacme+" in x.evidence["open"] for x in scoped.findings) and "inside the GitHub organization acme" in scoped.reason


def test_github_code_links_stay_inert_in_the_html_page():
    rep = report.build_report("org", "example.com", "retype", [githubcode.run("example.com", Fake(), {})], [], "0.4.0", "2026-12-02T10:00Z")
    page = htmlreport.to_html(rep)
    assert "<a " not in page and "Some steps are yours" in page and "Not every source ran in full" not in page
    assert "Nothing was checked for you" in report.to_markdown(rep)


def test_a_partial_source_still_warns_next_to_a_manual_one():
    rep = report.build_report("org", "example.com", "retype", [githubcode.run("example.com", Fake(), {}), SourceResult("ct", "partial", "x")], [], "0.4.0", "x")
    assert "Not every source ran in full" in htmlreport.to_html(rep) and "not a clean result" in report.to_markdown(rep)


# ---- HIBP domain search -----------------------------------------------------

def test_domain_search_without_a_key_is_skipped_and_asks_nothing():
    f = Fake()
    res = hibp_domain.run("example.com", f, {})
    assert res.status == "skipped" and f.log == [] and res.attribution == ""


def test_domain_search_counts_only_by_default():
    res = hibp_domain.run("example.com", fake(), OPTS)
    assert res.status == "ok" and "haveibeenpwned.com" in res.attribution
    f = {x.id: x for x in res.findings}
    assert f["hibp-domain.summary"].evidence == {"addresses": 3, "breaches": 3}
    assert f["hibp-domain.breach:Adobe"].evidence["addresses_on_domain"] == 2 and f["hibp-domain.breach:Adobe"].severity == "high"
    assert f["hibp-domain.breach:Forum"].severity == "medium"
    text = blob(res)
    assert not any(a in text for a in ("alice", "bob", "carol", "@example.com"))


def test_staff_addresses_appear_only_when_asked_and_are_masked_in_a_redacted_report():
    res = hibp_domain.run("example.com", fake(), dict(OPTS, include_accounts=True))
    acc = {x.id: x for x in res.findings}["hibp-domain.breach:Adobe"].evidence["accounts"]
    assert acc == ["alice@example.com", "bob@example.com"]
    rep = report.build_report("org", "example.com", "retype", [res], [], "0.4.0", "2026-12-02T10:00Z", redact=True)
    shown = json.dumps(rep)
    assert "alice@" not in shown and "a***@example.com" in shown


def test_a_sensitive_breach_is_never_named():
    res = hibp_domain.run("example.com", fake(), OPTS)
    text = blob(res)
    assert "AdultSite" not in text and "Adult Site" not in text
    assert "hibp-domain.breach:other1" in ids(res)
    assert "marks as sensitive" in {x.id: x for x in res.findings}["hibp-domain.breach:other1"].title


def test_an_unlisted_breach_is_never_named_and_the_source_is_partial():
    res = hibp_domain.run("example.com", fake({"alice": ["BrandNewBreach"]}), OPTS)
    assert "BrandNewBreach" not in blob(res) and "hibp-domain.breach:other1" in ids(res)
    assert res.status == "partial" and "not named or rated" in res.reason
    assert {x.id: x for x in res.findings}["hibp-domain.breach:other1"].severity == "medium"


@pytest.mark.parametrize("flag", [None, "no", 0, "false"])
def test_a_breach_is_named_only_when_hibp_positively_says_not_sensitive(flag):
    entry = {"Name": "Adobe", "Title": "Adobe Title", "DataClasses": ["Passwords"]}
    if flag != "missing":
        entry["IsSensitive"] = flag
    res = hibp_domain.run("example.com", Fake({DOM: {"alice": ["Adobe"]}, LIST: [entry]}), OPTS)
    assert "Adobe" not in blob(res) and res.status == "partial"


def test_a_missing_sensitivity_key_is_unknown_too():
    res = hibp_domain.run("example.com", Fake({DOM: {"alice": ["Adobe"]}, LIST: [{"Name": "Adobe", "Title": "Adobe Title", "DataClasses": []}]}), OPTS)
    assert "Adobe" not in blob(res) and res.status == "partial"


def test_the_account_list_says_how_many_were_left_out():
    many = {"u%03d" % i: ["Adobe"] for i in range(hibp_domain.MAX_ACCOUNTS + 5)}
    res = hibp_domain.run("example.com", Fake({DOM: many, LIST: BREACH_LIST}), dict(OPTS, include_accounts=True))
    ev = {x.id: x for x in res.findings}["hibp-domain.breach:Adobe"].evidence
    assert len(ev["accounts"]) == hibp_domain.MAX_ACCOUNTS and ev["accounts_omitted"] == 5


def test_a_json_404_from_a_gateway_is_not_none_found():
    assert hibp_domain.run("example.com", Fake({DOM: (404, {"error": "route not found"})}), OPTS).status == "error"


def test_the_env_file_search_uses_a_path_pattern():
    res = githubcode.run("example.com", Fake(), {})
    url = {x.id: x.evidence["open"] for x in res.findings}["github-code.search:env-files"]
    assert "path%3A%2F%28%5E%7C%5C%2F%29%5C.env%24%2F+%22example.com%22" in url


@pytest.mark.parametrize("bad_list", [500, (200, {"not": "a list"}), (200, [])])
def test_if_the_public_breach_list_is_unusable_nothing_is_named_and_it_is_partial(bad_list):
    res = hibp_domain.run("example.com", Fake({DOM: ANSWER, LIST: bad_list}), OPTS)
    assert res.status == "partial" and "not named or rated" in res.reason
    assert not any(n in blob(res) for n in ("Adobe", "Some Forum", "AdultSite"))
    assert {x.id: x for x in res.findings}["hibp-domain.summary"].evidence["addresses"] == 3


def test_breach_list_failure_is_partial_not_an_error():
    f = Fake({DOM: ANSWER, LIST: NetworkRefused("request failed: TimeoutError")})
    assert hibp_domain.run("example.com", f, OPTS).status == "partial"


def test_the_key_goes_only_to_the_domain_search_not_the_public_list():
    f = fake()
    hibp_domain.run("example.com", f, OPTS)
    assert f.headers[0]["hibp-api-key"] == KEY and "hibp-api-key" not in f.headers[1]
    assert f.log[0].endswith("/breachedDomain/example.com")


def test_unverified_domain_is_skipped_not_clean():
    res = hibp_domain.run("example.com", Fake({DOM: 403}), OPTS)
    assert res.status == "skipped" and "not verified" in res.reason and not res.findings and res.attribution == ""


@pytest.mark.parametrize("code", [401, 429])
def test_key_and_rate_problems_are_errors(code):
    res = hibp_domain.run("example.com", Fake({DOM: code}), OPTS)
    assert res.status == "error" and not res.findings


def test_a_404_is_none_found_but_a_web_page_404_is_not():
    assert ids(hibp_domain.run("example.com", Fake({DOM: 404}), OPTS)) == {"hibp-domain.none"}

    class Page(Fake):
        def http_get(self, url, headers=None):
            return HttpAnswer(404, b"<html>Bad gateway</html>", {})

    assert hibp_domain.run("example.com", Page(), OPTS).status == "error"


@pytest.mark.parametrize("body", [{}, {"a": []}, {"a": "Adobe"}, {"a": [1]}, ["a"]])
def test_wrong_shapes_are_errors(body):
    assert hibp_domain.run("example.com", Fake({DOM: (200, body)}), OPTS).status == "error"


def test_the_key_is_never_in_the_findings():
    assert KEY not in blob(hibp_domain.run("example.com", fake(), OPTS))


# ---- modes and the CLI ------------------------------------------------------

def test_new_org_sources_cannot_run_in_person_mode():
    replies = iter(["yes", "jane@example.com"])
    person = gates.confirm_person_interactive("jane@example.com", None, lambda prompt: next(replies), True, lambda *_: None)
    f = Fake()
    for src in (hibp_domain, githubcode):
        with pytest.raises(gates.GateError):
            engine.run_audit(person, f, [src], {})
    assert f.log == []


def org_args(tmp_path, **kw):
    ns = dict(domain="example.com", run=True, dkim_selector=[], verify_token=None, out=str(tmp_path), no_redact=False, html=False, github_org=None,
              skip=["dns", "ct", "rdap", "shodan"])
    ns.update(kw)
    return argparse.Namespace(**ns)


def run_org(tmp_path, f, **kw):
    lines = []
    rc = cli.cmd_org(org_args(tmp_path, **kw), input_fn=lambda p: "example.com", is_tty=True, transport=f, out=lines.append)
    return rc, lines


def test_end_to_end_the_report_has_counts_manual_links_and_the_credit(tmp_path, monkeypatch):
    monkeypatch.setenv("HIBP_API_KEY", KEY)
    rc, lines = run_org(tmp_path, fake(), html=True, github_org="acme")
    assert rc == 0
    rep = json.loads(next(tmp_path.glob("*.json")).read_text(encoding="utf-8"))
    st = {s["id"]: s["status"] for s in rep["sources"]}
    assert st["hibp-domain"] == "ok" and st["github-code"] == "manual" and rep["attributions"]
    everything = "".join(p.read_text(encoding="utf-8") for p in tmp_path.iterdir())
    assert "alice" not in everything and "AdultSite" not in everything and KEY not in everything
    assert any("github-code: manual" in l for l in lines)


def test_no_redact_run_includes_staff_addresses(tmp_path, monkeypatch):
    monkeypatch.setenv("HIBP_API_KEY", KEY)
    run_org(tmp_path, fake(), no_redact=True)
    assert "alice@example.com" in next(tmp_path.glob("*.json")).read_text(encoding="utf-8")


def test_plan_lists_the_domain_search_and_the_manual_links_without_requests(tmp_path, monkeypatch):
    monkeypatch.setenv("HIBP_API_KEY", KEY)
    f, lines = Fake(), []
    cli.cmd_org(org_args(tmp_path, run=False, skip=["dns", "ct", "rdap", "shodan"]), transport=f, out=lines.append)
    text = "\n".join(lines)
    assert f.log == [] and "breachedDomain/example.com" in text and "no requests: this source only prepares GitHub" in text


def test_a_bad_github_org_exits_before_anything(tmp_path):
    f = Fake()
    rc, _ = run_org(tmp_path, f, github_org="bad org!")
    assert rc == 2 and f.log == [] and not list(tmp_path.iterdir())
