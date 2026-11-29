# lookalike-watch

Find the look-alike domains of your brand that fraudsters register for phishing and fake invoices, using only public DNS, certificate-transparency and RDAP data.

![HTML report rendered from fictional demo data for examplebrand.ch](docs/sample-report.png)

*Screenshot: the HTML report for the fictional brand `examplebrand.ch`, rendered offline from fixture data by [`scripts/demo_report.py`](scripts/demo_report.py). All domains shown are invented.*

`lookalike-watch` generates the domains a fraudster would pick for `example.ch` (typos, homoglyphs and IDN/punycode, `example-ch.com`, other TLDs, `example-rechnung.ch`, `example-switzerland.com`, ...), checks which ones exist, and scores each registered one with the reasons behind the score and what to do about it. Run it on a schedule in `watch` mode and it reports only what is new since the last run.

It is defensive and read-only: it never contacts the domains it finds (one optional HTTP HEAD, off by default), never scans ports and never changes DNS, mailboxes or tenants.

## Why look-alike domains matter for invoice fraud

Business e-mail compromise (BEC) usually ends with a convincing e-mail asking to pay a real-looking invoice to a new bank account. Look-alike domains are one of the main tools:

- The FBI's IC3 counted 305,033 BEC incidents and USD 55.5 billion in exposed losses worldwide between October 2013 and December 2023, and advises watching for links with "misspellings of the actual domain name" and verifying changes in account information through a second channel ([IC3 PSA I-091124-PSA, 11 Sep 2024](https://www.ic3.gov/PSA/2024/PSA240911)).
- The Swiss Federal Office for Cyber Security (BACS/NCSC) describes a case where, after breaking into a mailbox, attackers registered a domain that looked like the company's but ended in `.cam` instead of `.com`, and did the same for the customers' domains, to insert themselves into the conversation ([BACS, week 50/2024 review](https://www.bacs.admin.ch/en/24w50-en)).
- BACS also warns about fake invoices sent in a company's name and tells readers to watch for small differences such as `info@company-switzerland.com` instead of `info@company.ch` ([BACS, week 25/2025 review](https://www.bacs.admin.ch/en/25w25-en)).
- MITRE ATT&CK lists registering look-alike domains, "including through use of homoglyphs or use of a different top-level domain (TLD)", as technique [T1583.001 Acquire Infrastructure: Domains](https://attack.mitre.org/techniques/T1583/001/).

Because of the two BACS cases, `.cam` is in the default TLD list and `switzerland / schweiz / suisse / svizzera / swiss` are in the default word list.

## Features

- **Candidate generator** (no network): omission, repetition, transposition, adjacent-key replacement and insertion on QWERTY and QWERTZ, ASCII homoglyphs (`rn`/`m`, `l`/`1`, `o`/`0`, ...), Unicode homoglyphs as IDN/punycode (Latin diacritics, Cyrillic and Greek look-alikes, full-Cyrillic homographs), hyphenation, subdomain-as-domain (`example-ch.com`, `wwwexample.ch`), TLD swaps (`.ch .li .com .net .org .co .io .eu .de .fr .it .info .biz .online .site .cam`) and added words in EN/DE/FR/IT (`invoice billing payment secure login support rechnung zahlung facture paiement fattura` plus country words). About 300 to 470 candidates per brand, depending on the name's length.
- **DNS** via dnspython: NS first (an NXDOMAIN costs one query), then A/AAAA/MX/TXT, with bounded concurrency (default 32) and timeouts. Detects RFC 7505 null MX, SPF records and known parking/for-sale name servers.
- **Certificate transparency** via crt.sh JSON: one brand-wide search (`%brand%`) that also discovers registered names the generator did not think of, plus per-name queries for typos and homoglyphs. Requests are spaced 3 s apart, retried with backoff on 429/5xx, cached on disk for 12 h and sent with the User-Agent `lookalike-watch/<version>` (no e-mail, no URL). A health check asks crt.sh about your own domain first and warns when crt.sh looks incomplete. Optional second source: SSLMate Cert Spotter (`--certspotter`).
- **RDAP** (IANA bootstrap) for registration date, registrar and abuse contact, where the TLD has an RDAP server.
- **Risk score with explanations**: every point comes with a sentence ("Has MX records: it can receive e-mail ..."), and every finding gets concrete actions (mail-filter blocklist, warn finance staff, report to the registrar's abuse contact from RDAP, keep a parked domain on watch). Unregistered high-value look-alikes are listed as defensive-registration suggestions.
- **Watch mode** with local SQLite: stores each run and reports only new domains or domains that became more dangerous (gained MX, first certificate, live address, higher level).
- **Outputs**: console, JSON, CSV and a self-contained HTML report (inline CSS, no JavaScript, no CDN, light and dark).

## Quick start

Replace `example.ch` with a domain you own or are responsible for.

```bash
git clone https://github.com/itsdkg/lookalike-watch && cd lookalike-watch
uv sync

# 1. See what would be checked (no network)
uv run lookalike-watch generate example.ch

# 2. One full scan with all reports
uv run lookalike-watch scan example.ch --owned example.li,example.com \
    --html reports/example.html --json reports/example.json --csv reports/example.csv

# 3. Watch mode: first run stores a baseline, later runs show only new findings
uv run lookalike-watch watch example.ch --owned @examples/owned.txt --html reports/new.html
uv run lookalike-watch history
```

Useful options: `--resolver 1.1.1.1,9.9.9.9`, `--concurrency 32`, `--no-ct`, `--no-rdap`, `--certspotter`, `--ct-limit 40`, `--cert-days 30`, `--registration-days 90`, `--min-level medium`, `--fail-on-new` (exit status 3 for cron/CI alerting), `--home <dir>` (state and cache, default `./data`). No API keys are needed; `CERTSPOTTER_API_KEY` is optional (see `.env.example`).

### Scheduled job

- **cron** (daily at 06:17): `17 6 * * * cd /path/to/lookalike-watch && uv run lookalike-watch watch example.ch --owned @owned.txt --quiet --html reports/latest.html --fail-on-new || mail -s "new look-alike domains" you@example.ch < reports/latest.html`
- **GitHub Actions**: copy [`examples/scheduled-watch.yml`](examples/scheduled-watch.yml) into a private repository. It keeps the SQLite state in the Actions cache, uploads the HTML report and fails the job (so GitHub e-mails you) when something new appears.

## How it works

```mermaid
flowchart LR
    A[brand domain] --> B[generator<br/>300+ candidates]
    B --> C[DNS NS first<br/>then A/AAAA/MX/TXT]
    A --> D[crt.sh %brand%<br/>discovers extra names]
    D --> C
    C -->|registered| E[crt.sh per name<br/>+ optional Cert Spotter]
    C -->|registered| F[RDAP<br/>date, registrar, abuse]
    C -.->|opt-in only| G[one HTTPS HEAD]
    E --> H[scoring<br/>points + reasons + actions]
    F --> H
    G -.-> H
    H --> I[(SQLite<br/>watch state)]
    I --> J[new / escalated only]
    H --> K[console, JSON, CSV, HTML]
    J --> K
```

### Scoring

| Signal | Points |
|---|---|
| Registered in DNS | 10 |
| Unicode (IDN) homoglyph / ASCII homoglyph | 25 / 20 |
| Brand + payment word / + country word / + other word | 20 / 15 / 10 |
| TLD swap, subdomain-as-domain, found only in CT | 10 |
| Typo (omission, repetition, transposition, key slip, hyphen) | 5 |
| MX records (can receive mail) / SPF record (set up to send) | 25 / 5 |
| First certificate for the name in the last 30 days | 15 |
| Registered in the last 90 days (RDAP) | 20 |
| Resolves and is not on a known parking service | 5 |
| Answered the opt-in HTTP HEAD with 2xx/3xx | 5 |
| Parked / registered more than three years ago | -5 / -10 |

Levels: high from 60, medium from 35, otherwise low; the score is capped at 100. Only the first certificate counts as new because active sites renew certificates every few weeks. The weights live in `scoring.py` (`WEIGHTS`) and are a judgement call, not a trained model.

## Results

**Real run.** On 29 Nov 2026 a real run on ojava.ch (the project owner's own domain) found 6 registered look-alikes, none high risk (4 medium, 2 low); names withheld because they are unrelated businesses. 315 candidates were checked with 0 DNS errors; a cold run took between 1 min 40 s and 3 min 14 s, a cached run a few seconds. Two caveats from that run:

- **crt.sh was degraded.** It returned no certificates for the brand's own domain or for the brand-wide `%brand%` search, while Cert Spotter listed certificates issued on 31 Oct 2026. The built-in health check flagged this. In the first run four crt.sh queries also failed (three non-JSON error pages, one HTTP 502). The brand-wide CT discovery therefore found nothing in that run, which is not the same as nothing existing.
- **No RDAP for `.ch`.** `.ch` and `.li` are not in the IANA RDAP bootstrap file (checked 29 Nov 2026), and neither are `.de .eu .it .io .co`, so registration dates for those TLDs stay unknown.

**Demo data.** To show what a finding looks like without naming real third parties, the screenshot and the table below come from fictional fixtures (`uv run python scripts/demo_report.py`), run through the same scan, scoring and report code:

| Domain (fictional) | Kind | Score | Signals |
|---|---|---|---|
| examp1ebrand.ch | homoglyph | 80 high | MX + SPF, first certificate 9 days old, resolves |
| examplebrand-rechnung.ch | payment word | 80 high | MX + SPF, first certificate 5 days old, resolves |
| examplebrand-switzerland.com | country word | 70 high | MX, registered 11 days ago (RDAP) |
| examplebrand-portal.ch | found only in CT | 40 medium | first certificate 3 days old, resolves |
| exampelbrand.ch | typo | 15 low | registered, no mail, no address |
| examplebrand-ch.com | subdomain-as-domain | 15 low | parked |
| examplebrand.net | TLD swap | 15 low | registered 2009, web only |

## Limitations

- **Coverage is only as good as the candidate list and public data.** A fraudster's name that no rule produces (for example `examplebrand-zahlungen.ch`) is only found if it shows up in CT logs. Domains registered without name servers look unregistered to DNS.
- **crt.sh is a free community service** and is often slow, rate-limited or incomplete (see the results above). The cache and health check help; `--certspotter` adds a second source but its free tier has a small hourly quota and no substring search.
- **RDAP is missing for many ccTLDs**, including `.ch` and `.li`. WHOIS is not used because it has no common format and rate limits vary per registry.
- **Parking detection is heuristic**, based on a short list of name-server and MX markers, without loading any web page. Without `--http-head` the tool cannot tell a live site from a blank server.
- **Short brands produce noise.** Five-letter names have many real, unrelated neighbours. The score explains itself so a human can decide quickly, but it still needs a human.
- **Registrable domain detection is simple** (first label is the brand; a small list of second-level suffixes like `co.uk`), without the full Public Suffix List.
- **Mixed-script IDNs** (for example one Cyrillic letter in a Latin name) are generated but rejected by most registries, so they rarely resolve.

### About the optional HTTP HEAD

`--http-head` sends exactly one `HEAD https://<domain>/` request to each registered look-alike that has an A or AAAA record, without following redirects or reading content, with a 5 s timeout. It is the only time the tool talks to a found domain directly, and the domain's operator can see your IP address in their logs. It is off by default; leave it off unless you accept that.

## Roadmap

- `--ignore` list for known unrelated neighbours, separate from `--owned`.
- Optional Public Suffix List support.
- Bit-flip and vowel-swap generators.
- Notification hooks (e-mail, Slack, Teams webhook) for new findings.
- More parking-service markers, with sources.

## Development

```bash
uv sync
uv run ruff check . && uv run ruff format --check .
uv run pytest          # 57 tests, fully offline: DNS, crt.sh, Cert Spotter and RDAP are mocked
```

## Credits

- Inspired by [dnstwist](https://github.com/elceef/dnstwist) by Marcin Ulikowski, which pioneered open-source domain permutation scanning. lookalike-watch is an independent implementation with its own code; no dnstwist code is used.
- [dnspython](https://www.dnspython.org/), [httpx](https://www.python-httpx.org/), [idna](https://github.com/kjd/idna); tests use [pytest](https://pytest.org/) and [respx](https://lundberg.github.io/respx/).
- Public data from [crt.sh](https://crt.sh/) (Sectigo), [Cert Spotter](https://sslmate.com/certspotter/) (SSLMate), the [IANA RDAP bootstrap](https://data.iana.org/rdap/) and the registries' RDAP servers.

## License

MIT, see [LICENSE](LICENSE).

---

Made by Dhanush Kalyan Guntaka, founder of [Ojava](https://ojava.ch), security monitoring for small businesses in Switzerland.
