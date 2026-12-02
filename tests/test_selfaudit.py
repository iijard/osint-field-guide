import argparse
import json

import pytest

from osintguide import cli
from osintguide.selfaudit import engine, gates, net, redact, report
from osintguide.selfaudit import cli as sacli
from osintguide.selfaudit.net import DnsAnswer
from osintguide.selfaudit.sources import dns as dns_source

TOKEN = "t" * 20


class FakeTransport:
    """Stands in for net.Transport: answers from a table and records every request."""

    def __init__(self, table=None):
        self.table = table or {}
        self.log = []

    def dns(self, name, rdtype):
        self.log.append("dns %s %s" % (rdtype, name))
        v = self.table.get((rdtype, name))
        if v is None:
            return DnsAnswer("nodata")
        if isinstance(v, DnsAnswer):
            return v
        return DnsAnswer("ok", v)

    def http_get(self, url, headers=None):  # pragma: no cover - slice 1 sources never call this
        raise AssertionError("unexpected http request")


def good_table(d="example.com"):
    return {
        ("NS", d): ["ns1.example.net."],
        ("MX", d): ["10 mail.example.com."],
        ("TXT", d): ['"v=spf1 ip4:203.0.113.7 -all"'],
        ("TXT", "_dmarc." + d): ['"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"'],
        ("CAA", d): ['0 issue "letsencrypt.org"'],
        ("DS", d): ["12345 13 2 ABCDEF"],
    }


def org_args(domain="example.com", **kw):
    ns = dict(domain=domain, run=True, dkim_selector=[], verify_token=None, out="OUT", no_redact=False, skip=["ct", "rdap", "shodan"])
    ns.update(kw)
    return argparse.Namespace(**ns)


# ---- gates: the retype rule -------------------------------------------------

def test_confirmation_cannot_be_made_directly():
    with pytest.raises(gates.GateError):
        gates.Confirmation("org", "example.com", "retype")


@pytest.mark.parametrize("typed", ["", "example.org", "www.example.com", "exampl.com", "https://example.com", "y"])
def test_wrong_retype_makes_zero_requests(typed, tmp_path):
    t = FakeTransport(good_table())
    rc = sacli.cmd_org(org_args(out=str(tmp_path)), input_fn=lambda _: typed, is_tty=True, transport=t, out=lambda *_: None)
    assert rc == 2
    assert t.log == []
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("typed", ["example.com", "  EXAMPLE.com ", "example.com."])
def test_exact_retype_passes_after_normalizing(typed, tmp_path):
    t = FakeTransport(good_table())
    rc = sacli.cmd_org(org_args(out=str(tmp_path)), input_fn=lambda _: typed, is_tty=True, transport=t, out=lambda *_: None)
    assert rc == 0
    assert t.log  # requests happened only after the gate


def test_no_terminal_and_no_token_refuses(tmp_path):
    t = FakeTransport(good_table())
    rc = sacli.cmd_org(org_args(out=str(tmp_path)), input_fn=lambda _: "example.com", is_tty=False, transport=t, out=lambda *_: None)
    assert rc == 2 and t.log == []


def test_permission_notice_is_shown_before_the_prompt():
    shown = []
    gates.confirm_org_interactive("example.com", lambda p: shown.append("PROMPT") or "example.com", True, out_fn=lambda m: shown.append(m))
    assert "PERMISSION NOTICE" in shown[0] and "example.com" in shown[0] and shown[-1] == "PROMPT"


def test_engine_refuses_without_confirmation():
    with pytest.raises(gates.GateError):
        engine.run_audit(object(), FakeTransport(), [dns_source], {})
    with pytest.raises(gates.GateError):
        engine.run_audit(None, FakeTransport(), [dns_source], {})


def test_there_is_no_flag_that_skips_the_gate():
    p = cli.build_parser()
    for bad in ("--yes", "--force", "--confirm", "--no-confirm", "--skip-confirmation"):
        with pytest.raises(SystemExit):
            p.parse_args(["self-audit", "org", "example.com", "--run", bad])


@pytest.mark.parametrize("bad", ["", "10.0.0.1", "localhost", "http://example.com", "*.example.com", "a@b.com", "example.com/x", "-x.com"])
def test_domain_input_must_be_a_bare_domain(bad):
    with pytest.raises(gates.GateError):
        gates.normalize_domain(bad)


# ---- gates: unattended DNS TXT ---------------------------------------------

def test_dns_txt_gate_passes_only_with_matching_record():
    ok = FakeTransport({("TXT", "_osint-guide.example.com"): ['"osint-guide-verify=%s"' % TOKEN]})
    assert gates.confirm_org_dns("example.com", TOKEN, ok).method == "dns-txt"
    for table in ({}, {("TXT", "_osint-guide.example.com"): ['"osint-guide-verify=other-token-value"']}):
        with pytest.raises(gates.GateError):
            gates.confirm_org_dns("example.com", TOKEN, FakeTransport(table))


def test_short_token_is_refused_without_any_lookup():
    t = FakeTransport()
    with pytest.raises(gates.GateError):
        gates.confirm_org_dns("example.com", "short", t)
    assert t.log == []


def test_unattended_run_and_no_redact_conflict(tmp_path):
    t = FakeTransport({**good_table(), ("TXT", "_osint-guide.example.com"): ['"osint-guide-verify=%s"' % TOKEN]})
    rc = sacli.cmd_org(org_args(out=str(tmp_path), verify_token=TOKEN, no_redact=True), transport=t, out=lambda *_: None)
    assert rc == 2
    assert not list(tmp_path.iterdir())


def test_env_token_still_needs_the_record(monkeypatch, tmp_path):
    monkeypatch.setenv("OSINT_GUIDE_VERIFY_TOKEN", TOKEN)
    t = FakeTransport(good_table())
    rc = sacli.cmd_org(org_args(out=str(tmp_path)), transport=t, out=lambda *_: None)
    assert rc == 2 and t.log == ["dns TXT _osint-guide.example.com"]


# ---- the network boundary ---------------------------------------------------

def test_without_run_flag_nothing_is_sent(tmp_path):
    lines = []
    t = FakeTransport(good_table())
    rc = sacli.cmd_org(org_args(run=False, out=str(tmp_path)), transport=t, out=lines.append)
    assert rc == 0 and t.log == [] and not list(tmp_path.iterdir())
    assert any("nothing has been sent" in l for l in lines)
    assert any("DNS MX example.com" in l for l in lines)


def test_default_transport_refuses_every_http_host_for_now():
    with pytest.raises(net.NetworkRefused):
        net.Transport().http_get("https://example.com/")
    with pytest.raises(net.NetworkRefused):
        net.Transport().http_get("http://crt.sh/?q=example.com")


def test_real_network_is_blocked_in_tests():
    t = net.Transport()
    a = t.dns("example.com", "NS")  # the real resolver tries the socket, which the fixture blocks
    assert a.status == "error"


def test_engine_target_comes_only_from_confirmation():
    conf = gates.confirm_org_interactive("example.com", lambda _: "example.com", True, out_fn=lambda *_: None)
    t = FakeTransport(good_table())
    engine.run_audit(conf, t, [dns_source], {})
    assert t.log and all(l.endswith("example.com") for l in t.log)


def test_a_failing_source_is_an_error_not_a_clean_result():
    class Boom:
        ID = "boom"
        MODE = "org"

        def run(self, *a):
            raise RuntimeError("x")

    conf = gates.confirm_org_interactive("example.com", lambda _: "example.com", True, out_fn=lambda *_: None)
    res = engine.run_audit(conf, FakeTransport(), [Boom()], {})
    assert res[0].status == "error" and not res[0].findings


# ---- DNS findings -----------------------------------------------------------

def ids(table, **opts):
    r = dns_source.run("example.com", FakeTransport(table), dict({"dkim_selectors": []}, **opts))
    return {f.id: f for f in r.findings}


def test_healthy_domain_has_no_medium_or_high():
    f = ids(good_table())
    assert not [x for x in f.values() if x.severity in ("high", "medium")]
    assert "dns.dmarc.enforced" in f and "dns.spf.ok" in f


def test_weak_mail_records_are_flagged():
    t = good_table()
    t[("TXT", "example.com")] = ['"v=spf1 +all"']
    t[("TXT", "_dmarc.example.com")] = ['"v=DMARC1; p=none"']
    del t[("CAA", "example.com")]
    f = ids(t)
    assert f["dns.spf.permissive"].severity == "high"
    assert f["dns.dmarc.policy-none"].severity == "medium"
    assert "dns.caa.missing" in f


def test_missing_spf_and_dmarc_matter_more_when_the_domain_has_mail():
    t = good_table()
    del t[("TXT", "example.com")]
    del t[("TXT", "_dmarc.example.com")]
    assert ids(t)["dns.spf.missing"].severity == "medium"
    del t[("MX", "example.com")]
    assert ids(t)["dns.spf.missing"].severity == "low"


def test_split_txt_chunks_are_joined():
    t = good_table()
    t[("TXT", "example.com")] = ['"v=spf1 include:a.example " "-all"']
    assert "dns.spf.ok" in ids(t)


def test_nxdomain_and_dns_errors():
    r = dns_source.run("example.com", FakeTransport({("NS", "example.com"): DnsAnswer("nxdomain")}), {})
    assert [f.id for f in r.findings] == ["dns.domain.nxdomain"]
    r = dns_source.run("example.com", FakeTransport({("NS", "example.com"): DnsAnswer("error", reason="timeout")}), {})
    assert r.status == "error" and not r.findings


def test_dkim_selectors_are_checked_only_when_given():
    t = good_table()
    t[("TXT", "s1._domainkey.example.com")] = ['"v=DKIM1; p=abc"']
    f = ids(t, dkim_selectors=["s1", "s2"])
    assert "dns.dkim.present:s1" in f and "dns.dkim.missing:s2" in f
    assert not any(k.startswith("dns.dkim") for k in ids(t))


# ---- redaction and report ---------------------------------------------------

def test_redaction_masks_emails_ips_tokens():
    s = "mail jane.doe@example.com from 203.0.113.77 and 2001:db8:1:2:3:4:5:6 key ghp_" + "A" * 30 + " deadbeef" * 8
    out = redact.redact_text(s)
    assert "jane.doe" not in out and "203.0.113.77" not in out and "A" * 30 not in out and "2001:db8:1:2:3:4:5:6" not in out
    assert "j***@example.com" in out and "203.0.113.x" in out
    assert "deadbeef" * 8 not in out


def test_report_is_redacted_by_default_and_diffable():
    t = good_table()
    t[("TXT", "example.com")] = ['"v=spf1 ip4:203.0.113.7 contact:admin@example.com -all"']
    conf = gates.confirm_org_interactive("example.com", lambda _: "example.com", True, out_fn=lambda *_: None)
    res = engine.run_audit(conf, FakeTransport(t), [dns_source], {})
    a = report.build_report("org", "example.com", "retype", res, ["x"], "0.0", "T")
    b = report.build_report("org", "example.com", "retype", list(res), ["x"], "0.0", "T")
    assert report.to_markdown(a) == report.to_markdown(b)
    blob = json.dumps(a) + report.to_markdown(a)
    assert "203.0.113.7" not in blob and "admin@" not in blob
    raw = report.build_report("org", "example.com", "retype", res, [], "0.0", "T", redact=False)
    assert "203.0.113.7" in json.dumps(raw) and raw["redacted"] is False


def test_unresolved_sources_are_called_out_in_markdown():
    from osintguide.selfaudit.findings import SourceResult

    rep = report.build_report("org", "example.com", "retype", [SourceResult("crtsh", "error", "timeout")], [], "0", "T")
    md = report.to_markdown(rep)
    assert "crtsh | error: timeout" in md and "not a clean result" in md


def test_written_files(tmp_path):
    t = FakeTransport(good_table())
    rc = sacli.cmd_org(org_args(out=str(tmp_path)), input_fn=lambda _: "example.com", is_tty=True, transport=t, out=lambda *_: None)
    assert rc == 0
    js = json.loads((tmp_path / "self-audit-org-example.com.json").read_text(encoding="utf-8"))
    assert js["schema_version"] == 1 and js["confirmed_by"] == "retype" and js["redacted"] is True
    assert (tmp_path / "self-audit-org-example.com.md").read_text(encoding="utf-8").startswith("# Exposure check: example.com")


# ---- fixes from the slice 1 review -------------------------------------------

def test_confirmation_cannot_be_changed_after_the_gate():
    conf = gates.confirm_org_interactive("example.com", lambda _: "example.com", True, out_fn=lambda *_: None)
    for name in ("target", "mode", "method"):
        with pytest.raises(gates.GateError):
            setattr(conf, name, "evil.example")
    assert conf.target == "example.com"


def test_evidence_from_dns_is_shown_as_inert_code():
    from osintguide.selfaudit.findings import Finding, SourceResult

    f = Finding("x", "dns", "info", "t", {"record": "![p](https://evil.example/p.png) `tick`"})
    md = report.to_markdown(report.build_report("org", "example.com", "retype", [SourceResult("dns", "ok", findings=[f])], [], "0", "T", redact=False))
    line = [l for l in md.splitlines() if "record:" in l][0]
    assert line.strip().startswith("- record: `![p](") and line.rstrip().endswith("`")
    assert line.count("`") == 2  # the original backtick was neutralized


def test_report_write_replaces_a_link_instead_of_following_it(tmp_path):
    import os

    victim = tmp_path / "victim.txt"
    victim.write_text("keep me")
    out = tmp_path / "out"
    out.mkdir()
    rep = report.build_report("org", "example.com", "retype", [], [], "0", "T")
    link = out / (report.report_stem(rep) + ".md")
    try:
        os.symlink(str(victim), str(link))
    except (OSError, NotImplementedError):
        pytest.skip("cannot create symlinks here")
    report.write_report(rep, out)
    assert victim.read_text() == "keep me"
    assert not link.is_symlink() and link.read_text(encoding="utf-8").startswith("# Exposure check")


def test_very_long_domain_still_gets_a_valid_file_name(tmp_path):
    d = ".".join(["a" * 63] * 3) + ".com"
    rep = report.build_report("org", d, "retype", [], [], "0", "T")
    assert len(report.report_stem(rep)) + len(".json") < 200
    md, js = report.write_report(rep, tmp_path)
    assert md.exists() and js.exists()


def test_redaction_gaps_from_review():
    out = redact.redact_text("ip6 2001:db8::42 and fe80::1 at 12:30:45, mail jane.o'brien@example.com")
    assert "2001:db8::42" not in out and "fe80::1" not in out and "42" not in out.split("at")[0].replace("2001:db8:0000", "")
    assert "12:30:45" in out
    assert "o'brien" not in out and "j***@example.com" in out
    out = redact.redact_text("rua=mailto:x@example.com; ruf=https://reports.example/v1/AbCdEf0123456789xyzQ/collect?k=Zz9Yy8Xx7Ww6Vv5Uu")
    assert "AbCdEf0123456789xyzQ" not in out and "Zz9Yy8Xx7Ww6Vv5Uu" not in out
    assert "https://reports.example/" in out and "collect" in out


def test_resolver_errors_are_never_reported_as_missing_controls():
    t = good_table()
    t[("TXT", "example.com")] = DnsAnswer("error", reason="timeout")
    r = dns_source.run("example.com", FakeTransport(t), {"dkim_selectors": []})
    assert r.status == "partial" and "TXT example.com: timeout" in r.reason
    assert not [f for f in r.findings if f.id.startswith("dns.spf")]
    assert "dns.dmarc.enforced" in {f.id for f in r.findings}  # checks that did run still report
    md = report.to_markdown(report.build_report("org", "example.com", "retype", [r], [], "0", "T"))
    assert "partial: TXT example.com: timeout" in md and "not a clean result" in md


def test_spf_neutral_and_redirect_are_not_called_open_relay():
    t = good_table()
    t[("TXT", "example.com")] = ['"v=spf1 ?all"']
    f = ids(t)
    assert f["dns.spf.neutral"].severity == "medium" and "dns.spf.permissive" not in f
    t[("TXT", "example.com")] = ['"v=spf1 redirect=_spf.example.net"']
    f = ids(t)
    assert "dns.spf.redirect" in f and not [k for k in f if k in ("dns.spf.no-all", "dns.spf.permissive")]


def test_version_tags_need_a_boundary_and_duplicates_are_flagged():
    t = good_table()
    t[("TXT", "example.com")] = ['"v=spf10 -all"']
    assert "dns.spf.missing" in ids(t)
    t = good_table()
    t[("TXT", "_dmarc.example.com")] = ['"v=DMARC1; p=reject"', '"v=DMARC1; p=none"']
    f = ids(t)
    assert "dns.dmarc.multiple" in f and "dns.dmarc.enforced" not in f


def test_dkim_needs_a_real_key():
    t = good_table()
    t[("TXT", "a._domainkey.example.com")] = ['"just some text"']
    t[("TXT", "b._domainkey.example.com")] = ['"v=DKIM1; k=rsa; p="']
    t[("TXT", "c._domainkey.example.com")] = ['"v=DKIM1; k=rsa; p=MIGfMA0GCSqG"']
    f = ids(t, dkim_selectors=["a", "b", "c"])
    assert "dns.dkim.missing:a" in f and f["dns.dkim.revoked:b"].severity == "medium" and "dns.dkim.present:c" in f


def test_null_mx_means_no_mail():
    t = good_table()
    t[("MX", "example.com")] = ["0 ."]
    f = ids(t)
    assert "dns.mx.none" in f and "dns.mx.list" not in f
