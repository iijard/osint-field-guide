"""The HTML report: escaped, script-free, deterministic, and honest about sources that did not run."""
import argparse
import json
import re
from html.parser import HTMLParser

import pytest

from osintguide.selfaudit import cli, htmlreport, report
from osintguide.selfaudit.findings import Finding, SourceResult
from osintguide.selfaudit.net import DnsAnswer

EVIL = '<script>alert(1)</script><img src=x onerror=alert(1)>"\'&'


def rep(findings=None, sources=None, redact=True, contacted=None):
    results = sources or [SourceResult("dns", "ok", findings=findings or [])]
    return report.build_report("org", "example.com", "retype", results, contacted or ["dns TXT example.com"], "0.4.0", "2026-12-02T10:00Z", redact=redact)


def F(fid="dns.spf.permissive", sev="high", title="SPF allows anyone", ev=None, fix="End the record with -all."):
    return Finding(fid, "dns", sev, title, ev if ev is not None else {"record": "v=spf1 +all"}, fix)


class Tags(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags, self.attrs = [], []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attrs += attrs


def parse(page):
    p = Tags()
    p.feed(page)
    return p


def test_hostile_text_everywhere_is_inert():
    r = rep([F(fid=EVIL, title=EVIL, ev={EVIL: EVIL}, fix=EVIL)], sources=[SourceResult("dns", "partial", EVIL, [F(fid=EVIL, title=EVIL, ev={EVIL: EVIL}, fix=EVIL)])], contacted=[EVIL])
    page = htmlreport.to_html(r)
    p = parse(page)
    assert "script" not in p.tags and "img" not in p.tags
    assert not [a for a, _ in p.attrs if a.startswith("on")]
    assert "<script" not in page.lower() and "<img" not in page.lower()


def test_page_has_no_scripts_links_or_outside_references_and_a_strict_csp():
    page = htmlreport.to_html(rep([F()]))
    p = parse(page)
    assert not {"script", "link", "iframe", "img", "object", "embed", "form", "a"} & set(p.tags)
    assert "http://" not in page and "https://" not in page and "src=" not in page
    csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', page).group(1)
    assert "default-src &#x27;none&#x27;" in csp and "script-src" not in csp and "connect-src" not in csp


def test_output_is_deterministic():
    assert htmlreport.to_html(rep([F(), F("dns.dmarc.missing", "medium", "No DMARC")])) == htmlreport.to_html(rep([F("dns.dmarc.missing", "medium", "No DMARC"), F()]))


def test_partial_source_is_not_presented_as_clean():
    page = htmlreport.to_html(rep(sources=[SourceResult("dns", "ok"), SourceResult("ct", "error", "crt.sh unavailable")]))
    assert "Not every source ran in full" in page and "not a clean result" in page
    assert htmlreport.to_html(rep(sources=[SourceResult("dns", "ok")])).count("Not every source ran in full") == 0


def test_fix_first_lists_high_and_medium_with_a_fix_in_severity_order():
    page = htmlreport.to_html(rep([F("a", "low", "Low one"), F("b", "medium", "Medium one"), F("c", "high", "High one"), F("d", "high", "No fix", fix="")]))
    first = page.split("<h2>Fix first</h2>")[1].split("<h2>All findings</h2>")[0]
    assert first.index("High one") < first.index("Medium one") and "Low one" not in first and "No fix" not in first


def test_filter_radios_precede_the_list_so_the_css_can_reach_it():
    page = htmlreport.to_html(rep([F()]))
    assert page.index('id="f-high"') < page.index('class="list"')
    assert all(('id="f-%s"' % s) in page for s in ("all", "high", "medium", "low", "info"))
    assert "#f-high:checked~.list" in page


def test_redaction_carries_through_to_the_page():
    r = rep([F(ev={"contact": "owner@example.com", "ip": "203.0.113.77"})])
    page = htmlreport.to_html(r)
    assert "owner@" not in page and "203.0.113.77" not in page and "o***@example.com" in page


def test_no_findings_page():
    assert "None." in htmlreport.to_html(rep([]))


def test_html_flag_writes_a_third_file_atomically(tmp_path):
    fake = type("T", (), {"log": [], "dns": lambda self, n, t: DnsAnswer("ok", ["ns1.example.net."]) if t == "NS" else DnsAnswer("nodata")})()
    args = argparse.Namespace(domain="example.com", run=True, dkim_selector=[], verify_token=None, out=str(tmp_path), no_redact=False, skip=["ct", "rdap", "shodan"], html=True)
    lines = []
    assert cli.cmd_org(args, input_fn=lambda p: "example.com", is_tty=True, transport=fake, out=lines.append) == 0
    names = sorted(p.suffix for p in tmp_path.iterdir())
    assert names == [".html", ".json", ".md"]
    page = next(tmp_path.glob("*.html")).read_text(encoding="utf-8")
    assert "Exposure check: example.com" in page
    assert not list(tmp_path.glob(".part-*"))
    assert any(".html" in l for l in lines)


def test_a_rerun_without_html_removes_the_old_unredacted_page(tmp_path):
    fake = type("T", (), {"log": [], "dns": lambda self, n, t: DnsAnswer("ok", ["owner@example.com"]) if t == "NS" else DnsAnswer("nodata")})()

    def run(**kw):
        a = dict(domain="example.com", run=True, dkim_selector=[], verify_token=None, out=str(tmp_path), no_redact=False, skip=["ct", "rdap", "shodan"], html=False)
        a.update(kw)
        return cli.cmd_org(argparse.Namespace(**a), input_fn=lambda p: "example.com", is_tty=True, transport=fake, out=lambda *_: None)

    assert run(html=True, no_redact=True) == 0
    assert list(tmp_path.glob("*.html"))
    assert run() == 0
    assert not list(tmp_path.glob("*.html"))
    assert sorted(p.suffix for p in tmp_path.iterdir()) == [".json", ".md"]


@pytest.mark.parametrize("status", ["partial", "skipped", "error"])
def test_every_non_ok_status_triggers_the_warning(status):
    assert "Not every source ran in full" in htmlreport.to_html(rep(sources=[SourceResult("ct", status, "why")]))


def test_list_is_a_direct_sibling_of_the_filter_radios():
    page = htmlreport.to_html(rep([F()]))
    block = page.split('<div class="filter">')[1]
    top_level = re.findall(r"<(input|label|div)\b", block.split('<div class="list">')[0])
    assert top_level and set(top_level) <= {"input", "label"}  # nothing wraps the radios between them and the list


def test_without_the_flag_no_html_is_written(tmp_path):
    fake = type("T", (), {"log": [], "dns": lambda self, n, t: DnsAnswer("nodata")})()
    args = argparse.Namespace(domain="example.com", run=True, dkim_selector=[], verify_token=None, out=str(tmp_path), no_redact=False, skip=["ct", "rdap", "shodan"])
    cli.cmd_org(args, input_fn=lambda p: "example.com", is_tty=True, transport=fake, out=lambda *_: None)
    assert sorted(p.suffix for p in tmp_path.iterdir()) == [".json", ".md"]
