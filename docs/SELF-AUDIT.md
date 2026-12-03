# Self-audit: what could a stranger find about you or your organization?

`osint-guide self-audit` looks at your own exposure the way an attacker would, using public sources only. It is the one
part of this project that makes network requests. Everything else only prints.

It never logs in anywhere, scans ports, connects to the servers of the domain you check, or searches by name, phone
number or street address. Reports hide email addresses, IP addresses and tokens by default.

## Two modes

| | Person mode | Organization mode |
|---|---|---|
| Command | `osint-guide self-audit person --email YOU --username YOU --run` | `osint-guide self-audit org example.com --run` |
| Checks | Have I Been Pwned breaches (your own key), whether a Gravatar is tied to the address, what GitHub shows a stranger | DNS and mail records, certificate logs, registration data, optional Shodan, Have I Been Pwned domain counts, GitHub code-search links |
| Gate | You read a notice, type `yes`, and retype your email address. Interactive only. | You read a notice and retype the domain. Unattended runs need a DNS TXT record instead. |
| Inputs | One email and at most one username per run | One domain |

Without `--run`, both modes print the plan, including every third party that will see your details, and send nothing.

## Run it

```sh
pipx install git+https://github.com/iijarrett/osint-field-guide
osint-guide self-audit org example.com                 # plan only, nothing sent
osint-guide self-audit org example.com --run --html    # Markdown, JSON and one HTML page in ./osint-self-audit/
```

Keys come from the environment, never from the command line: `HIBP_API_KEY`, `SHODAN_API_KEY`, `CERTSPOTTER_API_TOKEN`.
`--skip SOURCE` leaves a source out. A source that failed, was partial or was skipped is reported as such and never as clean.

## Compare two runs

```sh
osint-guide self-audit diff last-month.json this-month.json
osint-guide self-audit diff last-month.json this-month.json --fail-on-new high
```

`diff` is offline. A finding counts as resolved only if the source that produces it ran in full the second time.
Otherwise it is listed as "not rechecked".

For scheduled runs, `--fail-on high|medium|low` and `--fail-on-incomplete` give a non-zero exit code.

## Unattended runs for an organization

Publish a consent record on the domain, so only someone who controls its DNS can enable a scheduled run:

```
_osint-guide.example.com.  TXT  "osint-guide-verify=<random token, at least 16 characters>"
```

Pass the same token in the environment variable `OSINT_GUIDE_VERIFY_TOKEN`.

### Docker

```sh
docker build -t osint-guide .
mkdir -p out
docker run --rm --user "$(id -u):$(id -g)" -e OSINT_GUIDE_VERIFY_TOKEN -v "$PWD/out:/out" \
  osint-guide self-audit org example.com --run --out /out
```

### GitHub Action

[`examples/self-audit-weekly.yml`](../examples/self-audit-weekly.yml) runs the audit every week and uploads the report.
Put it in a **private** repository: the action refuses to run in a public one, because the reports and logs of a public
repository are public. Store the token as the secret `OSINT_GUIDE_VERIFY_TOKEN`.

## Desktop app

A window around the same engine, for people who would rather not use a terminal. Download the file for your system from
the release page, check its SHA-256 against `SHA256SUMS`, and open it.

- Windows: `osint-guide-windows-x64.exe`
- macOS: `osint-guide-macos-arm64.zip` (Apple Silicon) or `osint-guide-macos-intel.zip`

The apps are **not signed**. Windows SmartScreen will warn: choose "More info", then "Run anyway", only after checking
the checksum. On macOS, open System Settings, Privacy & Security, and choose "Open Anyway" for the app.

The window shows the same permission notice and asks for the same retyped confirmation. API keys you enter stay in memory
for one run and are cleared afterwards. Reports always use the redacted form. The app saves them to `~/osint-self-audit`
unless you choose another folder, and opens the HTML page in your browser.

## Limits you should know about

- **The typed confirmation is not proof of ownership.** It records that you were told and agreed. Only the DNS record
  (and, for the Have I Been Pwned domain search, Have I Been Pwned's own domain verification) proves control.
- **Proxy settings are honored.** If your system or environment sets an HTTPS proxy, requests go through it.
- **The registry host is checked, then connected to.** Registration data comes from the registry address named in the
  IANA bootstrap list. The tool checks that the address is public before connecting, but a hostile DNS answer could
  change between the check and the connection.
- **Cert Spotter's free tier is small.** Regular use needs your own token. crt.sh is tried first.
- **Have I Been Pwned is paid and needs credit.** Reports carry the required credit to haveibeenpwned.com. Breaches that
  Have I Been Pwned marks sensitive are never named.
- **Action reports are readable by anyone with access to the repository**, including logs and artifacts. Use a private
  repository and keep the retention short.
- **A clean report is not a safe organization.** It means these public sources showed nothing. It says nothing about
  what is not public, and sources that did not fully run are not clean.
