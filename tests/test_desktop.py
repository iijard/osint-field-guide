"""Slice 6: the desktop controller goes through the same gates, and the packaging files are pinned."""
import re
import sys
from pathlib import Path

import pytest

from osintguide.desktop import controller, selftest
from osintguide.selfaudit.net import DnsAnswer

from test_selfaudit import FakeTransport, good_table

ROOT = Path(__file__).resolve().parent.parent
SKIP_ORG = ["ct", "rdap", "shodan", "hibp-domain", "github-code"]


@pytest.mark.parametrize("typed", ["", "example.org", "www.example.com", "y", "https://example.com"])
def test_wrong_retype_runs_nothing_and_writes_nothing(tmp_path, typed):
    t = FakeTransport(good_table())
    o = controller.run("org", "example.com", typed, out_dir=tmp_path, transport=t, skip=SKIP_ORG)
    assert not o.ok and t.log == [] and not list(tmp_path.iterdir())


def test_org_run_after_exact_retype_writes_three_redacted_files(tmp_path):
    t = FakeTransport(good_table())
    o = controller.run("org", "example.com", " Example.COM ", out_dir=tmp_path, transport=t, skip=SKIP_ORG)
    assert o.ok and t.log
    assert sorted(Path(f).suffix for f in o.files) == [".html", ".json", ".md"]
    assert o.html.endswith(".html")


def test_bad_target_is_refused_by_the_gate(tmp_path):
    for bad in ("10.0.0.1", "localhost", "a@b.com", ""):
        assert not controller.run("org", bad, bad, out_dir=tmp_path, transport=FakeTransport()).ok
    assert not list(tmp_path.iterdir())


def test_person_needs_yes_and_a_matching_retype(tmp_path):
    t = FakeTransport()
    for attest, typed in (("", "me@example.com"), ("no", "me@example.com"), ("yes", "other@example.com"), ("yes", "")):
        o = controller.run("person", "me@example.com", typed, attest=attest, out_dir=tmp_path, transport=t, skip=["hibp", "github", "gravatar"])
        assert not o.ok
    assert t.log == [] and not list(tmp_path.iterdir())


def test_person_username_comes_from_the_gate(tmp_path):
    seen = {}

    class Probe:
        ID, MODE = "probe", "person"

        @staticmethod
        def run(target, transport, options):
            seen.update(options, target=target)
            from osintguide.selfaudit.findings import SourceResult
            return SourceResult("probe", "ok")

    import osintguide.desktop.controller as c
    orig = c.PERSON_SOURCES
    c.PERSON_SOURCES = [Probe]
    try:
        o = c.run("person", "me@example.com", "me@example.com", attest="yes", username="octo", out_dir=tmp_path, transport=FakeTransport())
    finally:
        c.PERSON_SOURCES = orig
    assert o.ok and seen["username"] == "octo" and seen["target"] == "me@example.com"


def test_keys_are_used_in_memory_and_never_written(tmp_path):
    secret = "k-" + "s3cret" * 4
    seen = {}

    class Probe:
        ID, MODE = "probe", "org"

        @staticmethod
        def run(target, transport, options):
            seen.update(options)
            from osintguide.selfaudit.findings import SourceResult
            return SourceResult("probe", "ok")

    import osintguide.desktop.controller as c
    orig = c.ALL_SOURCES
    c.ALL_SOURCES = [Probe]
    try:
        c.run("org", "example.com", "example.com", keys={"shodan_key": secret}, out_dir=tmp_path, transport=FakeTransport())
    finally:
        c.ALL_SOURCES = orig
    assert seen["shodan_key"] == secret
    for f in tmp_path.iterdir():
        assert secret not in f.read_text(encoding="utf-8")


def test_the_window_cannot_turn_off_redaction():
    src = (ROOT / "osintguide/desktop/controller.py").read_text(encoding="utf-8")
    assert "redact=True" in src and "include_accounts\": False" in src


def test_controller_has_no_gui_dependency():
    assert "tkinter" not in (ROOT / "osintguide/desktop/controller.py").read_text(encoding="utf-8")


def test_selftest_passes_offline():
    assert selftest.run() == "SELFTEST OK"


def test_selftest_writes_its_result_for_windowed_builds(tmp_path, monkeypatch, capsys):
    out = tmp_path / "r.txt"
    monkeypatch.setenv("OSINT_GUIDE_GUI_SELFTEST_OUT", str(out))
    assert selftest.main() == 0
    assert out.read_text(encoding="utf-8").strip() == "SELFTEST OK"


def test_gui_entry_point_is_declared():
    assert 'osint-guide-gui = "osintguide.desktop.app:main"' in (ROOT / "pyproject.toml").read_text(encoding="utf-8")


def test_release_workflow_is_pinned_least_privilege_and_draft_only():
    w = (ROOT / ".github/workflows/desktop.yml").read_text(encoding="utf-8")
    for ref in re.findall(r"^\s*-?\s*uses:\s*(\S+)", w, re.M):
        assert re.search(r"@[0-9a-f]{40}$", ref), ref
    assert re.search(r"^permissions:\n\s+contents: read$", w, re.M)
    assert w.count("contents: write") == 1 and "--draft" in w
    for label in ("windows-latest", "macos-15", "macos-15-intel"):
        assert "os: %s," % label in w
    assert "SHA256SUMS" in w and "OSINT_GUIDE_GUI_SELFTEST" in w
    assert "${{ github.event" not in w  # no event text goes anywhere near a shell


@pytest.mark.skipif(sys.platform.startswith("linux"), reason="needs a display for Tk")
def test_window_builds_and_consent_is_bound_to_what_the_notice_showed():
    import tkinter as tk
    from osintguide.desktop import app

    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no display")
    root.withdraw()
    try:
        app.build(root)
        root.update()
        p = root.osint_parts
        p["mode"].set("person")
        p["target"].set("me@example.com")
        p["user"].set("octo")
        p["show"]()
        assert str(p["run_btn"]["state"]) == "normal"
        p["typed"].set("me@example.com")
        p["attest"].set("yes")
        p["user"].set("someone-else")  # not the details the notice showed
        assert p["state"]["shown"] is None and str(p["run_btn"]["state"]) == "disabled"
        assert p["typed"].get() == "" and p["attest"].get() == ""
        p["show"]()
        p["state"]["running"] = True
        p["show"]()  # while a run is active, showing the notice does nothing
        assert p["state"]["shown"] is not None and p["state"]["running"] is True
    finally:
        root.destroy()
