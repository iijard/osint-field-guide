# Release check: osint-field-guide

Curated OSINT tool list. Tracks: Every project + Website / docs.

Kept per release. Copy of the run record from the Pre-Launch Review sheet. A tick needs dated evidence; "Not run" is an honest answer.

## Latest run

- Version / commit: 0.5.0 candidate, branch `selfaudit-docs` (commit a9e4260 plus later edits)
- Date: 2026-12-03
- Call: **not yet decided. Do not tag v0.5.0 until the "before tagging" list below is done.**
- Tracks: every project, Desktop / command-line, Website / docs (docs only)

## Every-project gates

| # | Gate | Result | Evidence / note |
|---|------|--------|-----------------|
| 1 | Tests pass from a clean checkout | Pass, with one gap | 369 passed, 2 skipped on Windows, Python 3.12, 2026-12-03. CI (ubuntu 3.9, Windows 3.12, macOS 3.12 and `validate`) was green on PRs #8, #9 and #10 before each merged. #11 was still running when this was written. Not run on a real Mac by hand yet. |
| 2 | Dependencies audited | Pass | `pip-audit` on `requirements.txt` and `requirements-dev.txt`: no known vulnerabilities, 2026-12-03. Runtime dependencies use lower bounds, not exact pins. | The Docker base image moved to `python:3.15-slim` (Dependabot #14); CI built it and ran the plan, not a real audit.
| 3 | Secrets scan is clean | Pass | `detect-secrets` over the working tree, 2026-12-04: every hit was a test fixture (fake keys, example credentials in URL-refusal tests) or a search-query string (`BEGIN PRIVATE KEY` in the GitHub code-search links). Git history: pattern search of the last 200 commits found only a test pattern in `redact.py`. gitleaks and trufflehog were not available. |
| 4 | Code scan (SAST) is clean | Pass, with accepted notes | `bandit` on `osintguide` and `scripts`, 2026-12-04: one HIGH (SHA-1 used only to shorten long file names) fixed by marking it non-security, names unchanged (PR #18). Remaining notes accepted: `urlopen` in maintainer scripts (hard-coded https, or now scheme-guarded), `subprocess` in the build script, `try/except pass` on a broken pipe, an environment variable name flagged as a password. Semgrep and CodeQL were not run. |
| 5 | AI security review done and triaged | Partial | Each of slices 1 to 6 was reviewed by Codex; every HIGH was fixed (slice 5: five, slice 6: two). A second tool (Claude Security) was not run on the whole tree. |
| 6 | Second reviewer on risky code | Pass | Codex reviewed the gates, network boundary, redaction, Action and desktop window. Different model from the author. |
| 7 | Build and supply chain locked down | Partial | Actions pinned to full commit SHAs, base image pinned by digest, Dependabot configured (PRs #12 to #15 merged on 2026-12-04; pytest 9 ignored because it needs Python 3.10+), release job creates drafts only. Not verified: protected main, signed or attested release, SBOM, Scorecard, PyInstaller version pin. |
| 8 | Accounts and tokens are safe | Not run | |
| 9 | Licences checked | Not run | New: PyInstaller (GPL with a bootloader exception for bundled apps), Have I Been Pwned attribution requirement (reports carry it). |
| 10 | Privacy reviewed | Partial | By design: person mode checks only the user's own details, plans list every third party, reports are redacted by default, keys are not stored. No written privacy review. |
| 11 | Threat model written | Not run | Limits are listed in `docs/SELF-AUDIT.md`; no formal model. |
| 12 | Backup restored once, rollback rehearsed | Not applicable | Nothing hosted. |
| 13 | Monitoring on | Not applicable | Nothing hosted. |
| 14 | Security contact and incident plan | Partial | `SECURITY.md` exists. No incident plan recorded. |
| 15 | README lets a stranger build, run and verify it | Partial | README and `docs/SELF-AUDIT.md` updated. Not tested by someone starting from nothing. |

## Desktop / command-line track

| Item | Result | Note |
|---|---|---|
| Code signing and notarization | Not done, accepted | Apps are unsigned. SmartScreen and Gatekeeper warnings are documented. |
| Published checksums | Partly exercised | Each build job wrote and uploaded its `.sha256` file on PR #10. The step that combines them into `SHA256SUMS` and creates the draft release only runs on a `v*` tag and has not run. |
| Packaged build runs | Pass in CI, not by hand | Windows `.exe` built locally and its self-test passed. On PR #10 the workflow built Windows x64, macOS Apple Silicon (`macos-15`) and macOS Intel (`macos-15-intel`), and each build's self-test passed. Opening the app on a real Mac (Gatekeeper prompt, window layout) has not been checked. |
| Clean-VM install | Not run | |
| Antivirus false-positive check | Not run | Do not upload builds to VirusTotal; uploads are public. |
| Fuzzing | Not run | |

## Before tagging v0.5.0

1. Get CI green on PR #11. PRs #8, #9 and #10 are merged with green CI, which includes the Docker, pipx, Action-refusal and desktop-build jobs.
2. Confirm on the first real run: Have I Been Pwned "nothing found" is an empty 404, and the GitHub env-file search link opens correctly.
3. Run `desktop.yml` by hand and test one download on a real Mac.
4. Done 2026-12-04: secrets scan and code scan (see gates 3 and 4). A second code scanner (Semgrep or CodeQL) is optional.
5. Decide whether the `v0.5.0` reference in `examples/self-audit-weekly.yml` is correct once the tag exists.

## Website / docs track

Not run. Docs changes are Markdown only. Work through the Website / docs track in the Pre-Launch Review sheet for the published pages.

## Open findings

None rated high. Medium and low items from the per-slice reviews are in the local `BACKLOG.md` (untracked).

## Accepted risks

Revisit by 2027-03-03.

- The typed confirmation does not prove ownership. DNS records and Have I Been Pwned's own domain verification do.
- Proxy settings are honored.
- The registry host is checked, then connected to; a hostile DNS answer could change in between.
- Desktop apps are unsigned.
- Reports uploaded by the Action are readable by anyone with access to the private repository.
