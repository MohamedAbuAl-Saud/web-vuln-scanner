# Web Vulnerability Scanner

A Flask web application that runs ten vulnerability classes against a target, confirms every finding with a second request, and reports the result with evidence, severity and remediation.

![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![Flask](https://img.shields.io/badge/flask-3.x-black)
![License](https://img.shields.io/badge/license-MIT-green)

> **Authorized testing only.** Use this tool on systems you own or have written permission to test. Unauthorized scanning is illegal in most countries.

## Screenshots

The dashboard, with the scan form, the ten classes and the crawl settings:

![Scanner dashboard](docs/dashboard-empty.png)

A scan in progress: phase stepper, live counters and findings as they are confirmed:

![Scan running](docs/dashboard-running.png)

The results view: KPI row, severity distribution chart and a colour-coded card per finding:

![Scan results](docs/dashboard-results.png)

## What it checks

Ten classes, each with its own payload set and its own confirmation rule. Every class baselines the normal response first and needs the same signal twice before it reports anything.

| Class | Payloads and confirmation |
| --- | --- |
| **SQL Injection** | Error, boolean and time based tests across MySQL, MSSQL, PostgreSQL, Oracle, SQLite and generic drivers. The error signature must be absent from the baseline and repeat; boolean pairs must separate the true and false branch twice with the original request closer to the true one; time based payloads need the delay twice plus a zero delay control. |
| **Cross-Site Scripting** | Reflected across HTML body, attribute, script, tag and URL contexts, stored through form submissions, and DOM sinks fed by client side sources. The payload must come back unencoded, in the detected context, twice. |
| **CSRF** | Token presence, token identity across two sessions, token-less POST submissions, state changing GET requests, and cookie SameSite, Secure and HttpOnly flags. |
| **Open Redirect** | Six bypass shapes: absolute, protocol relative, backslash, scheme-less, userinfo and percent encoded. The Location header must point off site twice, and the original value must not already redirect. |
| **OS Command Injection** | Output markers across eight separators, and shell sleep with a zero delay control. A reflected payload that never executes is not reported. |
| **Path Traversal / LFI** | Plain, dotted, encoded, double encoded and backslash traversal against file parameters. The file marker must be absent from the baseline and appear twice. |
| **SSRF** | Loopback, private ranges, decimal and IPv6 forms and cloud metadata endpoints on URL parameters. An internal marker must return twice, with the payload itself stripped from the response first so a reflected URL is never a finding. |
| **XXE** | File read entities, parameter entities, PHP filter wrappers and XInclude, sent as an XML body. The file marker must return twice. |
| **SSTI** | Engine fingerprinting across Jinja2, Twig, Freemarker, Spring, ERB, Handlebars, Thymeleaf and Razor, proven with a safe arithmetic expression. Nothing is executed on the server. |
| **Security Misconfiguration** | Missing security headers, server version disclosure, session cookies without Secure, HttpOnly or SameSite, exposed dot files such as `.git` and `.env`, server status pages and directory listing. |

A scan also collects passive information from the first response: server header, powered by header, detected technologies and missing security headers.

Every finding carries the payload, the response evidence, the parameter and a remediation line. The results page and the HTML export both show a per class breakdown of how many test cases and payloads each class ran.

## Features

- Depth limited crawler that discovers same host pages, links, query parameters and forms.
- Rate limiting, request timeouts and a bounded worker pool.
- Confirmation step for every finding, so a single odd response is never enough.
- Ten vulnerability classes, each with a payload set and a double confirmation rule.
- Severity levels (Critical, High, Medium, Low, Info) with payload, response evidence and remediation.
- Per class coverage counters: test cases, payloads sent and findings, shown on the results page and in the export.
- JSON and HTML report export from the results page, the HTML one standalone and styled.
- Dashboard interface: fixed sidebar navigation, KPI row, severity distribution chart and finding cards colour-coded by severity.
- Live progress view with a phase stepper, pages crawled, injection points tested and findings as they are confirmed.
- All settings in one `.env` file: timeouts, worker count, crawl depth, page and point limits, sleep seconds, active CSRF probing.

## Requirements

- Python 3.9 or newer
- Flask, requests, beautifulsoup4, python-dotenv

## Installation

```bash
git clone https://github.com/MohamedAbuAl-Saud/web-vuln-scanner.git
cd web-vuln-scanner
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

## Usage

Start the application:

```bash
python app.py
```

Open `http://127.0.0.1:5000`, enter a target URL, choose the checks, and press **Scan**.

The scanner crawls the site first, then tests every parameter it found in query strings and form fields. Time based SQL injection adds a deliberate delay, so a full scan of a small site takes a few seconds to a couple of minutes depending on the limits in `.env`.

### Exports

- `GET /scan/<scan_id>/report.json` returns the full result object.
- `GET /scan/<scan_id>/report.html` returns a standalone HTML report with the same findings.

Example JSON shape:

```json
{
  "target": "https://example.com/",
  "summary": {
    "total": 2,
    "by_severity": { "Critical": 0, "High": 1, "Medium": 1, "Low": 0, "Info": 0 },
    "pages_crawled": 12,
    "forms_found": 4,
    "points_tested": 18
  },
  "findings": [
    {
      "check": "Cross-Site Scripting",
      "title": "Reflected cross-site scripting",
      "severity": "High",
      "url": "https://example.com/search",
      "method": "GET",
      "parameter": "q",
      "payload": "<svg/onload=alert('wvs1a2b3c4d')>",
      "evidence": "context: html | reflection reproduced twice | response: <p>Results for <svg/onload=alert('wvs1a2b3c4d')></p>",
      "remediation": "Encode output for the exact context it lands in ...",
      "confidence": "high"
    }
  ]
}
```

## Configuration

Every value lives in `.env`. Copy `.env.example` to `.env` and edit it; `.env` itself is not tracked by git.

| Variable | Default | Meaning |
| --- | --- | --- |
| `HOST` / `PORT` | `127.0.0.1` / `5000` | Where the Flask app listens |
| `REQUEST_TIMEOUT` | `12` | Timeout per HTTP request, in seconds |
| `REQUEST_DELAY` | `0.15` | Minimum pause between requests, in seconds |
| `MAX_WORKERS` | `6` | Parallel scan workers |
| `CRAWL_DEPTH` | `2` | Crawl depth |
| `MAX_PAGES` | `25` | Page cap per scan |
| `MAX_INJECTION_POINTS` | `40` | Parameter and form field cap per scan |
| `TIME_BASED_ENABLED` | `true` | Enable time based SQL injection |
| `SQLI_SLEEP_SECONDS` | `5` | Delay used by the time based payload |
| `MAX_TIME_BASED_TESTS` | `14` | Time based attempts per scan |
| `CSRF_ACTIVE_PROBE` | `true` | Send token-less POST submissions while checking forms |
| `MAX_SCAN_SECONDS` | `420` | Hard stop for one scan |
| `VERIFY_TLS` | `false` | Verify TLS certificates of the target |
| `RESULT_TTL_SECONDS` | `3600` | How long a finished scan stays in memory |

## Project layout

```
app.py                  Flask routes, form handling, exports
config.py               .env loading and the settings object
scanner/
  engine.py             scan pipeline: fetch, crawl, test, analyse
  crawler.py            depth limited crawler for pages, links and forms
  http_client.py        session, rate limiter, response capture
  models.py             finding, injection point, form and result objects
  payloads.py           payload sets and SQL error signatures
  passive.py            passive information from the first response
  report.py             JSON and standalone HTML reports
  store.py              in-memory scan store with expiry
  validation.py         target URL validation
  checks/common.py      request, similarity and snippet helpers shared by the checks
  checks/sqli.py        SQL injection
  checks/xss.py         reflected, stored and DOM cross-site scripting
  checks/csrf.py        CSRF and cookie flags
  checks/open_redirect.py  open redirect
  checks/cmdi.py        OS command injection
  checks/traversal.py   path traversal and local file inclusion
  checks/ssrf.py        server side request forgery
  checks/xxe.py         XML external entity injection
  checks/ssti.py        server side template injection
  checks/misconfig.py   headers, cookies, exposed files, directory listing
templates/              Jinja pages: sidebar shell, form, progress, results
static/css/style.css    the whole design, one light theme
static/js/app.js        progress polling for the running scan view
tests/test_web.py       route, API and export tests
docs/                   the three screenshots above
```

`DEVELOPER.md` explains what each module does and how the pieces connect.

## Tests

```bash
python3 -m pytest tests -v
```

`tests/test_web.py` covers the scan form, target validation, the running and finished views, the status API, the 404 paths and both exports, using seeded scan results.

`tests/test_checks.py` starts a deliberately vulnerable Flask target in two modes, vulnerable and hardened, and runs every class against both. Each of the ten classes has a true positive case that must be reported and a false positive case that must stay silent.

## Notes on accuracy

The scanner prefers a missed finding over a wrong one:

- SQL error signatures must not exist in the clean baseline response and must repeat on a second request.
- Boolean SQL injection compares response similarity across a true and a false condition, requires the original request to match the true branch, and requires the same similarity on a repeated run.
- Time based SQL injection needs the delayed response twice plus a fast zero delay control.
- XSS needs the raw payload, not an escaped copy, in two responses.
- Open redirect needs the Location header to point at an external host twice.
- A form with no token field is only raised to High when the server accepts a submission without any token.

## Author

**Author:** Mohamed Abu Al-Saud Izzat
**Telegram:** [@A_Y_TR](https://t.me/A_Y_TR)

&copy; 2026 Mohamed Abu Al-Saud Izzat. All rights reserved.

## Disclaimer

This tool sends real requests, including payloads that look like attacks, to the target you enter. Run it only against systems you own or have explicit written permission to test. The authors take no responsibility for misuse or damage.

## License

MIT. See [LICENSE](LICENSE).

## Copyright

© 2026 Mohamed Abu Al-Saud Izzat. All rights reserved.
