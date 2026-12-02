import socket
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT))


@pytest.fixture(autouse=True)
def no_real_network(monkeypatch):
    """No test may touch the network. Tests use fakes; a stray real request fails loudly."""

    def refuse(*a, **k):
        raise AssertionError("a test tried to use the real network")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    monkeypatch.setattr(socket.socket, "sendto", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    """A verify token in the developer's environment must not change which gate a test takes."""
    for name in ("OSINT_GUIDE_VERIFY_TOKEN", "SHODAN_API_KEY", "CERTSPOTTER_API_TOKEN", "HIBP_API_KEY"):
        monkeypatch.delenv(name, raising=False)
