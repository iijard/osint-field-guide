# Changelog

Notable changes to the guide. Newest first. Tool-level changes (a tool added, dropped or re-rated) are recorded here;
routine review-date updates are not.

## 0.5.0, 2026-12-03

- **Delivery for `self-audit`.** `osint-guide self-audit diff OLD.json NEW.json` compares two saved reports offline: new,
  resolved and changed findings, and "not rechecked" for findings whose source did not run in full the second time.
  `--fail-on SEVERITY` and `--fail-on-incomplete` give scheduled runs a non-zero exit code. A `Dockerfile` (base image pinned
  by digest, non-root user) and a composite GitHub Action (`action.yml`) run the audit on a company's own domain; the Action
  refuses to run in a public repository and needs the DNS TXT consent token. `examples/self-audit-weekly.yml` is a weekly
  workflow to copy into a private repository. Dependabot keeps the pinned actions, base image and Python dependencies fresh.
- **Desktop app.** `osint-guide-gui` (and one-file downloads for Windows, and macOS on Apple Silicon and Intel) is a window
  around the same gates, sources and reports. It shows the same permission notice, needs the same retyped confirmation,
  voids that confirmation if the details change, keeps API keys in memory for one run only, and always writes redacted
  reports. The apps are unsigned; the release workflow builds them, self-tests each build, publishes SHA-256 sums and only
  ever creates a draft release. New docs page: `docs/SELF-AUDIT.md`.
- Fixed DNS lookups failing on machines whose resolver list contains servers from networks they have left (common with VPNs): each configured resolver now gets 2 seconds inside a 10 second total, the resolver that answers is asked first afterwards, and the run stops waiting after three lookups in a row time out everywhere. Only resolvers already on the system's list are used.
- The guide commands still never run anything; the README now says that `self-audit` is the one exception.
- Started `osint-guide self-audit`, the first command that makes network requests. This slice adds organization mode
  with DNS and mail-record checks only (`self-audit org <domain>`). Without `--run` it prints what it would contact and
  sends nothing. With `--run` it shows a permission notice and requires the domain to be retyped; unattended runs
  must instead find a matching TXT record at `_osint-guide.<domain>`. Reports are Markdown plus JSON, redacted by
  default. All network access goes through one module with a host allow-list, timeouts and no retries. Adds the
  `dnspython` dependency. `pivot-map.json` and `tools.json` are unchanged.
- `self-audit org` now also reads certificate transparency logs (crt.sh, with Cert Spotter as a fallback), domain
  registration data over RDAP (expiry, transfer lock, public contact details), and, with your own `SHODAN_API_KEY`,
  Shodan's names and open ports for the domain's main addresses. The plan lists every third party that will see the
  domain name. `--skip SOURCE` leaves a source out. A source that fails or is skipped is reported as such, never as clean.
- `self-audit org --html` also writes one self-contained HTML page: severity counts, a "fix first" list, source
  status, and findings you can filter by severity. It has no scripts, no links and no outside requests, carries a
  Content Security Policy that blocks them, escapes every value, and is built from the already redacted report.
- `self-audit person --email YOU --username YOU` checks only your own details: Have I Been Pwned breaches (needs your own
  `HIBP_API_KEY`; reports credit haveibeenpwned.com), whether a public Gravatar profile is tied to your address (only a
  hash is sent), and what GitHub shows a stranger (profile fields, and public commits that carry your address). It makes you
  confirm the details are yours and retype the address, runs only in an interactive terminal, takes one email and one
  username per run, and has no name, phone or address input. Report file names do not contain the address.
- `self-audit org` gained two sources. `hibp-domain` is the Have I Been Pwned domain search (needs your own `HIBP_API_KEY`
  and a domain verified in your HIBP dashboard, which is HIBP's own proof that you control it): the report shows counts by
  breach, never staff addresses unless you run interactively with `--no-redact`, and never names a breach HIBP marks as
  sensitive. `github-code` makes no request at all: it writes ready-made GitHub code-search links for the domain (limit them
  with `--github-org`) for you to open while signed in, and is marked `manual` in the report because nothing was checked.

## 0.4.0, 2026-11-26

- Added `docs/tools.json` and `scripts/build_tools_json.py`: every one of the guide's 87 tools as data, with section,
  tier, kind, one-line summary, last-checked date, a link to its entry, and the pivot-map data types it is reachable
  from. Entries in the gated tier are named but carry only name, section, tier and link, with no summary or other
  detail; a test enforces that. CI checks the file is current.

## 0.3.0, 2026-11-25

- Added the pivot map: `data/pivots.yml` (14 kinds of thing an investigator can hold, 55 pivots between them, each
  naming the guide tools that make the hop) and `scripts/build_pivot_map.py`, which generates
  `docs/pivot-map.html` (one self-contained page, no network requests, light and dark themes, works on a phone) and
  `docs/pivot-map.json` (the same graph with tool names and links resolved, for other sites to render).
- The validator now checks the pivot data: every endpoint and tool must exist, workflow steps are not tools, and
  gated tools are rejected so the map never names the gated tier.
- CI checks that the generated pivot files are current. The page's fonts (IBM Plex Sans and JetBrains Mono, SIL Open
  Font License) are kept in `scripts/fonts/` with their licenses.

## 0.2.2, 2026-11-25

- WhatsMyName moved to the skip list: its author archived it on 9 November 2026. Blackbird's entry now says the
  dataset it reads is frozen.
- Blackbird's repository moved on GitHub from `p1ngul1n0` to `antoniaci`; links and clone line updated.
- Fixed a placeholder link in the secret-scanners entry. The validator now rejects links containing `<`, `>` or a
  space.
- Removed the SpyOnWeb link (unreachable on 25 November 2026) from the tracker-IDs entry.
- Health check: retries on HTTP 502 and 504; an optional `data/health_ignore.yml` lists accepted exceptions that
  expire after at most 180 days and appear in the report; repositories whose entry already says stale, dormant or
  slowing are no longer flagged as quiet.

## 0.2.1, 2026-11-25

- Added `docs/METHODOLOGY.md`: how the guide's loop maps to the Berkeley Protocol's investigative cycle, a
  principle-by-principle check of the guide, the ethics and lawful-use rules, how entries are chosen and kept, and
  the guide's limits.
- Fixed the Berkeley Protocol entry: it listed seven stages with "assessment" twice. The Protocol's cycle has six.

## 0.2.0, 2026-11-24

- Added `osint-guide`, an offline command-line reader: `sections`, `list`, `search`, `show` and `install`, with
  `--os` filtering and `--json` output. It only prints; it never runs an install line or touches the network.
- Packaged with a `pyproject.toml`; the data folder is bundled into the wheel.

## 0.1.0, 2026-11-23

- First public version: 88 entries in 15 sections (a setup section, 13 sections organized by what you hold, and a
  cross-cutting tradecraft section), plus a skip list of 15 entries.
- Install lines for Windows (winget), macOS (Homebrew) and Linux (apt) wherever a tool needs installing.
- Data in `data/*.yml`; README and `docs/` generated from it; validation, tests and a weekly tool-health check in CI.
