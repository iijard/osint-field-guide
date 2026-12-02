"""Slice 2 sources: certificate transparency, RDAP, Shodan. No test touches the network."""
import datetime
import json

import pytest

from osintguide.selfaudit import net
from osintguide.selfaudit.net import DnsAnswer, HttpAnswer, NetworkRefused
from osintguide.selfaudit.redact import redact_obj
from osintguide.selfaudit.sources import ct, rdap, shodan

NOW = datetime.datetime(2026, 12, 2, tzinfo=datetime.timezone.utc)


class Fake:
    """Routes http_get by URL prefix. A value that is an Exception is raised; an int is a bare status."""

    def __init__(self, routes=None, dns=None):
        self.routes, self.dnsmap, self.log, self.headers, self.admitted = routes or {}, dns or {}, [], [], []

    def http_get(self, url, headers=None):
        self.log.append(url)
        self.headers.append(headers)
        for prefix, v in self.routes.items():
            if url.startswith(prefix):
                if isinstance(v, Exception):
                    raise v
                if isinstance(v, int):
                    return HttpAnswer(v, b"", {})
                return HttpAnswer(200, json.dumps(v).encode(), {})
        raise AssertionError("unexpected request: " + url)

    def dns(self, name, rdtype):
        v = self.dnsmap.get((rdtype, name))
        return v if isinstance(v, DnsAnswer) else DnsAnswer("ok", v) if v else DnsAnswer("nodata")

    def admit_host(self, host):
        self.admitted.append(host)


def ids(res):
    return {f.id for f in res.findings}


# ---- the network boundary ---------------------------------------------------

def test_new_hosts_are_on_the_allow_list_and_others_are_not():
    assert {"crt.sh", "api.certspotter.com", "data.iana.org", "api.shodan.io"} <= net.ALLOWED_HTTP_HOSTS
    with pytest.raises(NetworkRefused):
        net.Transport().http_get("https://rdap.verisign.com/com/v1/domain/example.com")  # not admitted


@pytest.mark.parametrize("bad", ["127.0.0.1", "localhost", "intranet", "a.local", "10.0.0.1", "x.internal", "", "evil.com:8443"])
def test_admit_host_rejects_unsafe_names(bad):
    with pytest.raises(NetworkRefused):
        net.Transport().admit_host(bad)


def test_admitted_host_is_reachable_for_that_transport_only():
    t = net.Transport()
    t.admit_host("rdap.example-registry.com")
    # the allow-list check passes; the socket guard in conftest then stops the real request
    with pytest.raises(AssertionError):
        t.http_get("https://rdap.example-registry.com/domain/x.com")
    with pytest.raises(NetworkRefused):
        net.Transport().http_get("https://rdap.example-registry.com/domain/x.com")


@pytest.mark.parametrize("url", ["https://crt.sh:8443/", "https://user:pw@crt.sh/", "http://crt.sh/"])
def test_port_credentials_and_http_are_refused(url):
    with pytest.raises(NetworkRefused):
        net.Transport().http_get(url)


# ---- certificate transparency ----------------------------------------------

CRT = [
    {"name_value": "example.com\nwww.example.com", "issuer_name": "C=US, O=Let's Encrypt, CN=R3"},
    {"name_value": "*.example.com\nstaging.example.com\nother-customer.org", "issuer_name": "C=US, O=Let's Encrypt, CN=R3"},
    {"name_value": "vpn-2.example.com", "issuer_name": "C=US, O=DigiCert Inc, CN=DigiCert TLS RSA"},
]


def test_ct_lists_only_names_in_scope_and_flags_internal_looking_ones():
    res = ct.run("example.com", Fake({"https://crt.sh/": CRT}), {})
    assert res.status == "ok"
    f = {x.id: x for x in res.findings}
    assert f["ct.hosts.list"].evidence["names"] == ["example.com", "staging.example.com", "vpn-2.example.com", "www.example.com"]
    assert "other-customer.org" not in json.dumps([x.evidence for x in res.findings])
    assert f["ct.wildcard"].evidence["names"] == ["*.example.com"]
    assert f["ct.names.internal-looking"].evidence["names"] == ["staging.example.com", "vpn-2.example.com"]
    assert f["ct.issuers.list"].evidence["issuers"] == ["DigiCert Inc", "Let's Encrypt"]


def test_ct_does_not_match_lookalike_suffixes():
    rows = [{"name_value": "evilexample.com\nwww.example.com.evil.net\nwww.example.com", "issuer_name": ""}]
    res = ct.run("example.com", Fake({"https://crt.sh/": rows}), {})
    assert {x.id: x for x in res.findings}["ct.hosts.list"].evidence["names"] == ["www.example.com"]


def test_ct_falls_back_to_certspotter_and_says_so():
    cs = [{"dns_names": ["www.example.com"], "issuer": {"friendly_name": "Let's Encrypt"}}]
    fake = Fake({"https://crt.sh/": 502, "https://api.certspotter.com/": cs})
    res = ct.run("example.com", fake, {})
    assert res.status == "ok" and "crt.sh unavailable" in res.reason and "without a token" in res.reason
    assert fake.headers[-1] is None


def test_certspotter_token_is_sent_as_bearer_and_never_reported():
    fake = Fake({"https://crt.sh/": NetworkRefused("request failed: TimeoutError"), "https://api.certspotter.com/": []})
    res = ct.run("example.com", fake, {"certspotter_token": "tok-SECRET-123456789"})
    assert fake.headers[-1] == {"Authorization": "Bearer tok-SECRET-123456789"}
    assert "SECRET" not in json.dumps(res.__dict__, default=lambda o: o.__dict__)


def test_ct_both_sources_down_is_an_error_not_clean():
    res = ct.run("example.com", Fake({"https://crt.sh/": 503, "https://api.certspotter.com/": 429}), {})
    assert res.status == "error" and not res.findings


def test_ct_unreadable_answer_is_a_failure():
    class Bad(Fake):
        def http_get(self, url, headers=None):
            return HttpAnswer(200, b"<html>gateway</html>", {})
    assert ct.run("example.com", Bad(), {}).status == "error"


def test_certspotter_full_page_is_partial():
    rows = [{"dns_names": ["h%d.example.com" % i], "issuer": {}} for i in range(100)]
    res = ct.run("example.com", Fake({"https://crt.sh/": 502, "https://api.certspotter.com/": rows}), {})
    assert res.status == "partial" and "full page" in res.reason


def test_ct_no_certificates():
    res = ct.run("example.com", Fake({"https://crt.sh/": []}), {})
    assert ids(res) == {"ct.hosts.none"}


# ---- RDAP -------------------------------------------------------------------

BOOT = {"services": [[["com", "net"], ["https://rdap.verisign.com/com/v1/"]], [["kg"], ["http://rdap.cctld.kg/"]]]}


def rdap_doc(expires="2027-12-02T00:00:00Z", status=("client transfer prohibited",), email="REDACTED FOR PRIVACY"):
    return {
        "status": list(status),
        "events": [{"eventAction": "expiration", "eventDate": expires}],
        "entities": [
            {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar Inc"]]]},
            {"roles": ["registrant"], "vcardArray": ["vcard", [["email", {}, "text", email]]]},
        ],
    }


def rdap_fake(doc, status_override=None):
    return Fake({"https://data.iana.org/rdap/dns.json": BOOT, "https://rdap.verisign.com/com/v1/domain/example.com": status_override or doc})


def test_rdap_healthy_domain():
    fake = rdap_fake(rdap_doc())
    res = rdap.run("example.com", fake, {"now": NOW})
    assert res.status == "ok" and ids(res) == {"rdap.expiry.date", "rdap.registrar"}
    assert fake.admitted == ["rdap.verisign.com"]


@pytest.mark.parametrize("expires,fid,sev", [
    ("2026-12-10T00:00:00Z", "rdap.expiry.soon", "high"),
    ("2026-12-25T00:00:00Z", "rdap.expiry.soon", "medium"),
    ("2026-11-01T00:00:00Z", "rdap.expiry.expired", "high"),
])
def test_rdap_expiry_thresholds(expires, fid, sev):
    res = rdap.run("example.com", rdap_fake(rdap_doc(expires)), {"now": NOW})
    f = [x for x in res.findings if x.id == fid]
    assert f and f[0].severity == sev


def test_rdap_missing_lock_and_public_contacts():
    res = rdap.run("example.com", rdap_fake(rdap_doc(status=("active",), email="owner@example.com")), {"now": NOW})
    assert {"rdap.lock.missing", "rdap.contacts.public"} <= ids(res)
    shown = redact_obj(json.dumps([f.evidence for f in res.findings]))
    assert "owner@" not in shown


def test_rdap_http_only_registry_is_skipped_not_clean():
    res = rdap.run("example.kg", Fake({"https://data.iana.org/rdap/dns.json": BOOT}), {})
    assert res.status == "skipped" and "plain http" in res.reason


def test_rdap_unknown_tld_is_skipped():
    assert rdap.run("example.zzz", Fake({"https://data.iana.org/rdap/dns.json": BOOT}), {}).status == "skipped"


def test_rdap_not_found_for_subdomain_is_info():
    res = rdap.run("www.example.com", Fake({"https://data.iana.org/rdap/dns.json": BOOT, "https://rdap.verisign.com/": 404}), {})
    assert ids(res) == {"rdap.not-found"}


def test_rdap_registry_error_is_error():
    res = rdap.run("example.com", Fake({"https://data.iana.org/rdap/dns.json": BOOT, "https://rdap.verisign.com/": 500}), {})
    assert res.status == "error"


def test_rdap_refused_registry_host_is_an_error():
    boot = {"services": [[["com"], ["https://127.0.0.1/rdap/"]]]}

    class Strict(Fake):
        def admit_host(self, host):
            net.Transport().admit_host(host)
    res = rdap.run("example.com", Strict({"https://data.iana.org/rdap/dns.json": boot}), {})
    assert res.status == "error"


# ---- Shodan -----------------------------------------------------------------

def sh_fake(host_doc=None, domain_doc=None, **extra):
    routes = {"https://api.shodan.io/dns/domain/": domain_doc if domain_doc is not None else {"subdomains": ["www", "mail", "*"], "more": False},
              "https://api.shodan.io/shodan/host/203.0.113.7": host_doc if host_doc is not None else 404}
    routes.update(extra)
    return Fake(routes, dns={("A", "example.com"): ["203.0.113.7"]})


OPTS = {"shodan_key": "KEY-abcdefghijkl", "pause": lambda s: None}


def test_shodan_without_key_is_skipped():
    assert shodan.run("example.com", Fake(), {}).status == "skipped"


def test_shodan_ports_severity_and_stable_ids_without_address():
    host = {"org": "Example Hosting", "ports": [22, 443, 3306], "data": [{"port": 3306, "product": "MySQL", "version": "5.7"}], "vulns": ["CVE-2020-0001"]}
    res = shodan.run("example.com", sh_fake(host), OPTS)
    assert res.status == "ok"
    sev = {f.evidence.get("port"): f.severity for f in res.findings if f.id.startswith("shodan.port")}
    assert sev == {22: "medium", 443: "info", 3306: "high"}
    assert any(f.id.startswith("shodan.vulns") and f.severity == "high" for f in res.findings)
    assert all("203.0.113" not in f.id for f in res.findings)
    names = [f for f in res.findings if f.id == "shodan.names.list"][0]
    assert names.evidence["names"] == ["mail.example.com", "www.example.com"]


def test_shodan_key_never_in_log_or_report():
    fake = sh_fake({"ports": [80]})
    res = shodan.run("example.com", fake, OPTS)
    assert "KEY-abcdefghijkl" not in json.dumps(res.__dict__, default=lambda o: o.__dict__)
    # the key is in the request URL (Shodan's design); the real Transport logs host and path only
    t = net.Transport()
    t.log.clear()
    with pytest.raises(AssertionError):
        t.http_get("https://api.shodan.io/dns/domain/example.com?key=KEY-abcdefghijkl")
    assert all("KEY-" not in line for line in t.log)


@pytest.mark.parametrize("code", [401, 402, 403, 429])
def test_shodan_account_problems_are_errors(code):
    res = shodan.run("example.com", sh_fake(domain_doc=code), OPTS)
    assert res.status == "error" and str(code) in res.reason


def test_shodan_more_results_and_host_failure_are_partial():
    res = shodan.run("example.com", sh_fake(domain_doc={"subdomains": ["www"], "more": True}), OPTS)
    assert res.status == "partial" and "more names" in res.reason
    res = shodan.run("example.com", sh_fake(host_doc=500), OPTS)
    assert res.status == "partial"


def test_shodan_pauses_between_requests_and_caps_addresses():
    waits = []
    ips = ["203.0.113.%d" % i for i in range(1, 9)]
    routes = {"https://api.shodan.io/dns/domain/": {"subdomains": []}}
    routes.update({"https://api.shodan.io/shodan/host/" + ip: 404 for ip in ips})
    fake = Fake(routes, dns={("A", "example.com"): ips})
    shodan.run("example.com", fake, {"shodan_key": "k", "pause": waits.append})
    assert len(waits) == shodan.MAX_IPS == len([u for u in fake.log if "/shodan/host/" in u])


def test_shodan_no_data_for_address_is_ok():
    assert shodan.run("example.com", sh_fake(host_doc=404), OPTS).status == "ok"


# ---- end to end through the CLI --------------------------------------------

def test_cli_runs_all_sources_and_report_marks_skipped_source(tmp_path):
    import argparse
    from osintguide.selfaudit import cli

    class T(Fake):
        pass

    fake = T({"https://crt.sh/": [{"name_value": "www.example.com", "issuer_name": ""}],
              "https://data.iana.org/rdap/dns.json": BOOT, "https://rdap.verisign.com/": rdap_doc()},
             dns={("NS", "example.com"): ["ns1.example.net."]})
    fake.log_dns = []
    args = argparse.Namespace(domain="example.com", run=True, dkim_selector=[], verify_token=None, out=str(tmp_path), no_redact=False, skip=[])
    lines = []
    assert cli.cmd_org(args, input_fn=lambda p: "example.com", is_tty=True, transport=fake, out=lines.append) == 0
    rep = json.loads(next(tmp_path.glob("*.json")).read_text())
    status = {s["id"]: s["status"] for s in rep["sources"]}
    assert status["ct"] == "ok" and status["rdap"] == "ok" and status["shodan"] == "skipped"


def test_cli_skip_leaves_a_source_out_of_the_plan(tmp_path):
    import argparse
    from osintguide.selfaudit import cli

    args = argparse.Namespace(domain="example.com", run=False, dkim_selector=[], verify_token=None, out=str(tmp_path), no_redact=False, skip=["ct", "rdap", "shodan"])
    lines = []
    cli.cmd_org(args, out=lines.append)
    text = "\n".join(lines)
    assert "crt.sh" not in text and "shodan" not in text.lower() and "DNS NS example.com" in text


def test_plan_names_every_third_party(tmp_path):
    import argparse
    from osintguide.selfaudit import cli

    args = argparse.Namespace(domain="example.com", run=False, dkim_selector=[], verify_token=None, out=str(tmp_path), no_redact=False, skip=[])
    lines = []
    cli.cmd_org(args, out=lines.append)
    text = "\n".join(lines)
    for host in ("crt.sh", "api.certspotter.com", "data.iana.org", "SHODAN_API_KEY"):
        assert host in text
