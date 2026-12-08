"""The only place the audit touches the network.

Rules enforced here, so no source can bypass them:
  * HTTPS only, to hosts in ALLOWED_HTTP_HOSTS (nothing else is reachable);
  * a hard timeout on every request and exactly one attempt: no retries, no loops;
  * redirects are not followed (a redirect would leave the allow-list);
  * DNS goes through one resolver with a short lifetime and one attempt per query.
Every request is recorded in `log` so the report can say what was contacted.
"""
from __future__ import annotations

import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import List, Optional
from urllib.parse import unquote, urlparse

from .. import __version__
from .redact import _EMAIL, _mask_email

# Hosts the audit may call over HTTPS. Each source adds its own host here when it is added.
# crt.sh and api.certspotter.com: certificate transparency search. data.iana.org: the RDAP bootstrap file.
# api.shodan.io: needs the user's own key. RDAP registry hosts are not listed: see Transport.admit_host.
# Person mode: haveibeenpwned.com (needs the user's key), api.gravatar.com and api.github.com (both unauthenticated).
ALLOWED_HTTP_HOSTS = frozenset({"crt.sh", "api.certspotter.com", "data.iana.org", "api.shodan.io",
                                "haveibeenpwned.com", "api.gravatar.com", "api.github.com"})
_HOST = re.compile(r"^[a-z0-9-]+(\.[a-z0-9-]+)+$")
HTTP_TIMEOUT = 15
DNS_LIFETIME = 10   # total time for one lookup, across all of the system's configured resolvers
DNS_TRY_TIMEOUT = 2  # time to wait for each configured resolver before trying the next
DNS_GIVE_UP_AFTER = 3  # consecutive lookups that timed out everywhere: stop waiting for the rest of this run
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
        self._admitted = set()
        self._dns_timeouts = 0

    def admit_host(self, host: str) -> None:
        """Allow HTTPS to one more host for this run only. Used for the registry server that the IANA
        bootstrap file names for a domain's TLD. The host must be a plain public-looking DNS name:
        no IP address, no single label, no local-only suffix."""
        h = (host or "").lower().rstrip(".")
        if not _HOST.match(h) or h.split(".")[-1].isdigit() or h.split(".")[-1] in ("local", "localhost", "internal", "lan", "home", "corp"):
            raise NetworkRefused("host cannot be admitted: %s" % host)
        self._admitted.add(h)

    def _get_resolver(self):
        if self._resolver is None:
            import dns.resolver

            r = dns.resolver.Resolver()
            r.timeout = DNS_TRY_TIMEOUT
            r.lifetime = DNS_LIFETIME
            self._resolver = r
        return self._resolver

    def dns(self, name: str, rdtype: str) -> DnsAnswer:
        self.log.append("dns %s %s" % (rdtype, name))
        import dns.exception
        import dns.resolver

        if self._dns_timeouts >= DNS_GIVE_UP_AFTER:
            return DnsAnswer("error", reason="timeout (no configured resolver answered earlier in this run)")
        resolver = self._get_resolver()
        try:
            ans = resolver.resolve(name, rdtype, raise_on_no_answer=True)
        except dns.resolver.NXDOMAIN:
            self._dns_timeouts = 0
            return DnsAnswer("nxdomain")
        except dns.resolver.NoAnswer:
            self._dns_timeouts = 0
            return DnsAnswer("nodata")
        except dns.exception.Timeout:
            self._dns_timeouts += 1
            return DnsAnswer("error", reason="timeout")
        except Exception as e:  # servfail, no nameservers, malformed
            return DnsAnswer("error", reason=type(e).__name__)
        self._dns_timeouts = 0
        self._prefer(resolver, getattr(ans, "nameserver", None))
        return DnsAnswer("ok", [r.to_text() for r in ans])

    @staticmethod
    def _prefer(resolver, server):
        """Laptops often list resolvers from networks they have left. Once one has answered, ask it first.
        Only servers already on the system's list are ever used."""
        try:
            ns = list(resolver.nameservers)
            if server in ns and ns[0] != server:
                resolver.nameservers = [server] + [n for n in ns if n != server]
        except Exception:  # an older or unusual resolver object: keep the order
            pass

    def http_get(self, url: str, headers: Optional[dict] = None) -> HttpAnswer:
        u = urlparse(url)
        host = (u.hostname or "").lower()
        if u.scheme != "https" or (host not in ALLOWED_HTTP_HOSTS and host not in self._admitted):
            raise NetworkRefused("host not on the allow-list: %s" % (u.hostname or url))
        try:
            port = u.port
        except ValueError:
            raise NetworkRefused("bad port in URL")
        if u.username or u.password or port not in (None, 443):
            raise NetworkRefused("URLs with credentials or a non-standard port are refused")
        # An address in the path ("%40") is decoded and masked here, so the log never holds a full address.
        self.log.append("https GET %s%s" % (u.hostname, "/".join(_EMAIL.sub(_mask_email, seg) for seg in unquote(u.path).split("/"))))
        req = urllib.request.Request(url, headers=dict({"User-Agent": USER_AGENT}, **(headers or {})))
        opener = urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(req, timeout=HTTP_TIMEOUT) as r:
                return HttpAnswer(r.status, r.read(MAX_BODY), dict(r.headers))
        except urllib.error.HTTPError as e:
            return HttpAnswer(e.code, e.read(MAX_BODY) if e.fp else b"", dict(e.headers or {}))
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise NetworkRefused("request failed: %s" % type(e).__name__)
