"""Slice 5: diff, --fail-on, and static checks of the delivery files (Dockerfile, action, example workflow)."""
import argparse
import json
import re
from pathlib import Path

import pytest

from osintguide import cli
from osintguide.selfaudit import cli as sacli
from osintguide.selfaudit import diff as diffmod
from osintguide.selfaudit.net import DnsAnswer

from test_selfaudit import FakeTransport, good_table, org_args

ROOT = Path(__file__).resolve().parent.parent


def rep(findings=(), sources=(("dns", "ok"),), mode="org", target="example.com", run_at="2026-01-01T00:00Z"):
    return {
        "tool": "osint-guide self-audit", "schema_version": 1, "mode": mode, "target": target,
        "run_at": run_at, "tool_version": "0.5.0",
        "findings": [{"id": i, "source": s, "severity": sev, "title": "t " + i} for i, s, sev in findings],
        "sources": [{"id": s, "status": st} for s, st in sources],
    }


def write(tmp_path, name, data):
    p = tmp_path / name
    p.write_text(json.dumps(data), encoding="utf-8")
    return str(p)


# ---- diff -------------------------------------------------------------------

def test_diff_buckets_new_resolved_and_changed():
    old = rep([("a", "dns", "high"), ("b", "dns", "low"), ("c", "dns", "low")])
    new = rep([("b", "dns", "medium"), ("c", "dns", "low"), ("d", "dns", "high")])
    res = diffmod.compare(old, new)
    assert [f["id"] for f, _ in res["new"]] == ["d"]
    assert [f["id"] for f in res["resolved"]] == ["a"]
    assert [(a["id"], a["severity"], b["severity"]) for a, b in res["changed"]] == [("b", "low", "medium")]


def test_a_finding_from_a_source_that_did_not_run_is_not_called_resolved():
    old = rep([("a", "dns", "high")], sources=[("dns", "ok")])
    for bad in ("error", "partial", "skipped"):
        new = rep([], sources=[("dns", bad)])
        res = diffmod.compare(old, new)
        assert res["resolved"] == [] and [f["id"] for f in res["not_rechecked"]] == ["a"]
    assert [f["id"] for f in diffmod.compare(old, rep([], sources=[("dns", "ok")]))["resolved"]] == ["a"]


def test_diff_refuses_different_targets_and_modes():
    with pytest.raises(diffmod.DiffError):
        diffmod.compare(rep(target="a.com"), rep(target="b.com"))
    with pytest.raises(diffmod.DiffError):
        diffmod.compare(rep(), rep(mode="person"))


@pytest.mark.parametrize("content", ["not json", "[]", '{"tool": "other", "schema_version": 1}', '{"tool": "osint-guide self-audit", "schema_version": 2}'])
def test_diff_load_rejects_foreign_files(tmp_path, content):
    p = tmp_path / "x.json"
    p.write_text(content, encoding="utf-8")
    with pytest.raises(diffmod.DiffError):
        diffmod.load(p)


def test_diff_load_rejects_huge_files(tmp_path, monkeypatch):
    p = write(tmp_path, "r.json", rep())
    monkeypatch.setattr(diffmod, "MAX_REPORT", 10)
    with pytest.raises(diffmod.DiffError):
        diffmod.load(p)


def test_diff_output_has_no_control_characters(tmp_path):
    evil = rep([("x\x1b[31m", "dns", "low")])
    evil["findings"][0]["title"] = "\x1b]0;owned\x07 title"
    lines = []
    old = rep()
    new = evil
    for line in diffmod.render(old, new, diffmod.compare(old, new)):
        lines.append(line)
    assert all(c.isprintable() for l in lines for c in l)


def test_diff_command_exit_codes(tmp_path):
    old = write(tmp_path, "old.json", rep())
    new = write(tmp_path, "new.json", rep([("n", "dns", "high")]))
    out = []
    ns = lambda **kw: argparse.Namespace(old=old, new=new, fail_on_new=None, **kw)  # noqa: E731
    assert sacli.cmd_diff(ns(), out=out.append) == 0
    assert sacli.cmd_diff(argparse.Namespace(old=old, new=new, fail_on_new="high"), out=out.append) == 1
    assert sacli.cmd_diff(argparse.Namespace(old=old, new=new, fail_on_new="low"), out=out.append) == 1
    quiet = write(tmp_path, "q.json", rep([("n", "dns", "low")]))
    assert sacli.cmd_diff(argparse.Namespace(old=old, new=quiet, fail_on_new="high"), out=out.append) == 0
    assert sacli.cmd_diff(argparse.Namespace(old=old, new=str(tmp_path / "missing.json"), fail_on_new=None), out=out.append) == 2


def test_diff_makes_no_network_request(tmp_path):
    # The autouse fixture makes any socket use fail; diff must simply work.
    a = write(tmp_path, "a.json", rep())
    assert sacli.cmd_diff(argparse.Namespace(old=a, new=a, fail_on_new=None), out=lambda *_: None) == 0


def test_diff_is_reachable_from_the_main_parser(tmp_path, capsys):
    a = write(tmp_path, "a.json", rep())
    assert cli.main(["self-audit", "diff", a, a]) == 0
    assert "New findings (0)" in capsys.readouterr().out


# ---- --fail-on / --fail-on-incomplete ---------------------------------------

def run_org(tmp_path, table, **kw):
    t = FakeTransport(table)
    return sacli.cmd_org(org_args(out=str(tmp_path), **kw), input_fn=lambda _: "example.com", is_tty=True, transport=t, out=lambda *_: None)


WEAK = {("NS", "example.com"): ["ns1.example.net."], ("MX", "example.com"): ["10 mail.example.com."]}


def test_fail_on_trips_only_at_or_above_the_threshold(tmp_path):
    assert run_org(tmp_path / "a", good_table(), fail_on="low") == 0
    assert run_org(tmp_path / "b", WEAK, fail_on="low") == 1
    assert run_org(tmp_path / "c", WEAK) == 0  # not asked, never fails


def test_fail_on_incomplete_trips_when_a_source_errors(tmp_path):
    broken = {("NS", "example.com"): DnsAnswer("error", reason="timeout")}
    assert run_org(tmp_path / "a", broken, fail_on_incomplete=True) == 1
    assert run_org(tmp_path / "b", broken) == 0
    assert run_org(tmp_path / "c", good_table(), fail_on_incomplete=True) == 0


def test_options_exist_on_the_parser():
    p = cli.build_parser()
    a = p.parse_args(["self-audit", "org", "example.com", "--fail-on", "high", "--fail-on-incomplete"])
    assert a.fail_on == "high" and a.fail_on_incomplete is True
    with pytest.raises(SystemExit):
        p.parse_args(["self-audit", "org", "example.com", "--fail-on", "urgent"])


# ---- static checks of the delivery files ------------------------------------

def read(name):
    return (ROOT / name).read_text(encoding="utf-8")


def test_dockerfile_is_pinned_and_not_root():
    d = read("Dockerfile")
    froms = re.findall(r"^FROM\s+(\S+)", d, re.M)
    assert froms and all(re.search(r"@sha256:[0-9a-f]{64}$", f) for f in froms)
    users = re.findall(r"^USER\s+(\S+)", d, re.M)
    assert users and users[-1] not in ("root", "0")
    assert re.search(r'^ENTRYPOINT \["osint-guide"\]', d, re.M)
    assert "ADD http" not in d and "curl" not in d


def test_dockerignore_keeps_secrets_and_local_files_out():
    ig = read(".dockerignore").split()
    for need in (".git", "**/.env", ".venv", "osint-self-audit"):
        assert need in ig


WORKFLOWS = ["action.yml", "examples/self-audit-weekly.yml", ".github/workflows/validate.yml", ".github/workflows/health.yml"]


@pytest.mark.parametrize("name", WORKFLOWS)
def test_third_party_actions_are_pinned_to_a_full_sha(name):
    for ref in re.findall(r"^\s*-?\s*uses:\s*(\S+)", read(name), re.M):
        if ref.startswith("./"):
            continue
        if ref.startswith("iijarrett/osint-field-guide@"):
            continue  # our own action, pinned by release tag in the example
        assert re.search(r"@[0-9a-f]{40}$", ref), "%s: %s is not pinned to a commit" % (name, ref)


def test_action_never_puts_inputs_into_shell_text():
    a = read("action.yml")
    for block in re.findall(r"^\s+run: \|\n((?:\s{8,}.*\n|\n)+)", a, re.M):
        assert "${{" not in block, "an expression inside a run: block lets an input become shell code"
    assert not re.search(r"^\s+run: [^|\n].*\$\{\{", a, re.M)


def test_action_refuses_public_repositories_first_and_fails_closed():
    a = read("action.yml")
    steps = a.split("    steps:\n", 1)[1] if "    steps:\n" in a else a.split("  steps:\n", 1)[1]
    first_run = steps.index("run: |")
    assert "Refuse to run in a public repository" in steps[:first_run]
    assert steps.index("Refuse to run") < steps.index("setup-python") < steps.index("pip install")
    refusal = steps[: steps.index("setup-python")]
    assert "set -euo pipefail" in refusal and '!= "true"' in refusal and "exit 1" in refusal


def test_action_passes_the_domain_after_double_dash_and_needs_the_token():
    a = read("action.yml")
    assert '-- "${DOMAIN}"' in a
    assert re.search(r"verify-token:\n(?:.*\n)*?\s+required: true", a)
    assert "--run" in a


def test_example_workflow_is_least_privilege_and_not_active_here():
    w = read("examples/self-audit-weekly.yml")
    assert re.search(r"^permissions:\n\s+contents: read$", w, re.M)
    assert "schedule:" in w and "cron:" in w
    assert not (ROOT / ".github" / "workflows" / "self-audit-weekly.yml").exists()


def test_dependabot_covers_actions_docker_and_pip():
    d = read(".github/dependabot.yml")
    for eco in ("github-actions", "docker", "pip"):
        assert "package-ecosystem: %s" % eco in d


# ---- review fixes -----------------------------------------------------------

import os
import sys


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs a FIFO")
def test_diff_load_does_not_block_on_a_fifo(tmp_path):
    p = tmp_path / "pipe.json"
    os.mkfifo(str(p))
    with pytest.raises(diffmod.DiffError):
        diffmod.load(p)


def test_diff_load_errors_never_echo_control_characters(tmp_path):
    name = "bad\x1b[31m.json" if sys.platform != "win32" else "bad.json"
    p = tmp_path / name
    p.write_text("nope", encoding="utf-8")
    with pytest.raises(diffmod.DiffError) as e:
        diffmod.load(p)
    assert all(c.isprintable() for c in str(e.value))


def test_diff_load_rejects_duplicate_and_malformed_records(tmp_path):
    dup = rep([("a", "dns", "low"), ("a", "dns", "high")])
    with pytest.raises(diffmod.DiffError):
        diffmod.load(write(tmp_path, "d.json", dup))
    bad = rep()
    bad["sources"] = [{"status": "ok"}]
    with pytest.raises(diffmod.DiffError):
        diffmod.load(write(tmp_path, "b.json", bad))


def test_a_manual_status_does_not_resolve_findings():
    old = rep([("a", "dns", "high")])
    res = diffmod.compare(old, rep([], sources=[("dns", "manual")]))
    assert res["resolved"] == [] and len(res["not_rechecked"]) == 1


def test_action_uses_a_fresh_report_directory_and_gates_publication_on_it():
    a = read("action.yml")
    assert "mktemp -d" in a
    assert a.index("id: guard") < a.index("id: prep")
    assert a.count("steps.prep.outputs.dir != ''") >= 2
    assert "runner.temp }}/osint-guide-report" not in a


def test_dockerignore_excludes_nested_secrets():
    ig = read(".dockerignore").split()
    assert "**/.env" in ig and "**/*.pem" in ig


# ---- DNS with stale resolvers (found on a real machine) ---------------------

import dns.exception
import dns.resolver

from osintguide.selfaudit import net


class StubAnswer(list):
    def __init__(self, items, nameserver):
        super().__init__(items)
        self.nameserver = nameserver


class StubRecord:
    def __init__(self, text):
        self.text = text

    def to_text(self):
        return self.text


class StubResolver:
    """Three stale servers that never answer, then one good one. Like a laptop that has left other networks."""

    def __init__(self, dead_everywhere=False):
        self.nameservers = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "9.9.9.9"]
        self.dead_everywhere = dead_everywhere
        self.calls = 0

    def resolve(self, name, rdtype, raise_on_no_answer=True):
        self.calls += 1
        if self.dead_everywhere:
            raise dns.exception.Timeout()
        return StubAnswer([StubRecord("ns1.example.net.")], self.nameservers[-1] if self.nameservers[0] == "10.0.0.1" else self.nameservers[0])


def test_per_server_timeout_is_shorter_than_the_total_so_one_dead_server_cannot_use_it_up():
    assert net.DNS_TRY_TIMEOUT < net.DNS_LIFETIME
    r = net.Transport()._get_resolver()
    assert r.timeout == net.DNS_TRY_TIMEOUT and r.lifetime == net.DNS_LIFETIME
    assert r.timeout * 3 <= r.lifetime  # three dead servers still leave time for a live one


def test_the_server_that_answered_is_asked_first_next_time():
    stub = StubResolver()
    t = net.Transport(resolver=stub)
    assert t.dns("example.com", "NS").status == "ok"
    assert stub.nameservers[0] == "9.9.9.9" and set(stub.nameservers) == {"10.0.0.1", "10.0.0.2", "10.0.0.3", "9.9.9.9"}


def test_it_never_adds_a_resolver_that_is_not_on_the_system_list():
    class Rogue(StubResolver):
        def resolve(self, *a, **k):
            return StubAnswer([StubRecord("x")], "8.8.8.8")  # not configured on this machine

    stub = Rogue()
    before = list(stub.nameservers)
    net.Transport(resolver=stub).dns("example.com", "NS")
    assert stub.nameservers == before


def test_it_stops_waiting_after_repeated_total_timeouts():
    stub = StubResolver(dead_everywhere=True)
    t = net.Transport(resolver=stub)
    results = [t.dns("example.com", "NS") for _ in range(6)]
    assert all(r.status == "error" and "timeout" in r.reason for r in results)
    assert stub.calls == net.DNS_GIVE_UP_AFTER  # the rest returned at once


def test_a_good_answer_resets_the_give_up_counter():
    class Flaky(StubResolver):
        def resolve(self, *a, **k):
            self.calls += 1
            if self.calls in (1, 2):
                raise dns.exception.Timeout()
            return StubAnswer([StubRecord("ok")], "9.9.9.9")

    t = net.Transport(resolver=Flaky())
    assert [t.dns("example.com", "NS").status for _ in range(5)] == ["error", "error", "ok", "ok", "ok"]
