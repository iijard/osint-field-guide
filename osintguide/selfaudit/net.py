"""The only place the audit touches the network.

Rules enforced here, so no source can bypass them:
  * HTTPS only, to hosts in ALLOWED_HTTP_HOSTS (nothing else is reachable);
  * a hard timeout on every request and exactly one attempt: no retries, no loops;
  * redirects are not followed (a redirect would leave the allow-list);
  * DNS goes through one resolver with a short lifetime and one attempt per query.
Every request is recorded in `log` so the report can say what was contacted.
"""
from __future__ import annotations

import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import List, Optional
from urllib.parse import urlparse

from .. import __version__

# Hosts the audit may call over HTTPS. Each source adds its own host here when it is added.
ALLOWED_HTTP_HOSTS = frozenset()
HTTP_TIMEOUT = 15
DNS_LIFETIME = 5
MAX_BODY = 5_000_000
USER_AGENT = "osint-guide-self-audit/%s (+https://github.com/iijarrett/osint-field-guide)" % __version__


class NetworkRefused(Exception):
    """A request was blocked before it left the machine, or failed."""


@dataclass
class DnsAnswer:
    status: str  # ok | nodata | nxdomain | error
    records: List[str] = field(default_factory=list)
    reason: str = ""


@dataclass
class HttpAnswer:
    status: int
    body: bytes
    headers: dict


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Transport:
    def __init__(self, resolver=None):
        self.log: List[str] = []
        self._resolver = resolver

    def _get_resolver(self):
        if self._resolver is None:
            import dns.resolver

            r = dns.resolver.Resolver()
            r.timeout = DNS_LIFETIME
            r.lifetime = DNS_LIFETIME
            self._resolver = r
        return self._resolver

    def dns(self, name: str, rdtype: str) -> DnsAnswer:
        self.log.append("dns %s %s" % (rdtype, name))
        import dns.exception
        import dns.resolver

        try:
            ans = self._get_resolver().resolve(name, rdtype, raise_on_no_answer=True)
        except dns.resolver.NXDOMAIN:
            return DnsAnswer("nxdomain")
        except dns.resolver.NoAnswer:
            return DnsAnswer("nodata")
        except dns.exception.Timeout:
            return DnsAnswer("error", reason="timeout")
        except Exception as e:  # servfail, no nameservers, malformed
            return DnsAnswer("error", reason=type(e).__name__)
        return DnsAnswer("ok", [r.to_text() for r in ans])

    def http_get(self, url: str, headers: Optional[dict] = None) -> HttpAnswer:
        u = urlparse(url)
        if u.scheme != "https" or (u.hostname or "").lower() not in ALLOWED_HTTP_HOSTS:
            raise NetworkRefused("host not on the allow-list: %s" % (u.hostname or url))
        self.log.append("https GET %s%s" % (u.hostname, u.path))
        req = urllib.request.Request(url, headers=dict({"User-Agent": USER_AGENT}, **(headers or {})))
        opener = urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(req, timeout=HTTP_TIMEOUT) as r:
                return HttpAnswer(r.status, r.read(MAX_BODY), dict(r.headers))
        except urllib.error.HTTPError as e:
            return HttpAnswer(e.code, e.read(MAX_BODY) if e.fp else b"", dict(e.headers or {}))
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise NetworkRefused("request failed: %s" % type(e).__name__)
