# Web Vulnerability Scanner

A Flask web application that runs four focused web vulnerability checks against a target, confirms every finding with a second request, and reports the result with evidence, severity and remediation.

![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![Flask](https://img.shields.io/badge/flask-3.x-black)
![License](https://img.shields.io/badge/license-MIT-green)

> **Authorized testing only.** Use this tool on systems you own or have written permission to test. Unauthorized scanning is illegal in most countries.

## Screenshots

The dashboard, with the scan form, the four checks and the crawl settings:

![Scanner dashboard](docs/dashboard-empty.png)

A scan in progress: phase stepper, live counters and findings as they are confirmed:

![Scan running](docs/dashboard-running.png)

The results view: KPI row, severity distribution chart and a colour-coded card per finding:

![Scan results](docs/dashboard-results.png)

## What it checks

| Check | How it decides a finding is real |
| --- | --- |
| **SQL Injection** | Error based payloads matched against MySQL, MSSQL, PostgreSQL, Oracle and SQLite error signatures, boolean based comparison of a true and a false condition, and time based payloads with a zero delay control. Each signal has to appear twice. |
| **Cross-Site Scripting** | A unique marker is sent first to locate the reflection, the injection context is detected (HTML body, attribute, script block, tag), then a context specific payload has to return unencoded in two separate responses. Encoded reflections are ignored. |
| **CSRF** | Every form is analysed for a token field, the token value is compared across two fresh sessions, token-less POST submissions are attempted, state changing GET requests are flagged, and session cookies are checked for SameSite, Secure and HttpOnly. |
| **Open Redirect** | URL style parameters are tested with external destinations. The finding needs a 3xx response whose Location header points to an outside host, confirmed twice. A redirect that stays on the same host is not reported. |

A scan also collects passive information from the first response: server header, powered by header, detected technologies and missing security headers. It is displayed separately and is never scored as a vulnerability.

## Features

- Depth limited crawler that discovers same host pages, links, query parameters and forms.
- Rate limiting, request timeouts and a bounded worker pool.
- Confirmation step for every finding, so a single odd response is never enough.
- Severity levels (Critical, High, Medium, Low, Info) with payload, response evidence and remediation.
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
  checks/sqli.py        SQL injection
  checks/xss.py         cross-site scripting
  checks/csrf.py        CSRF and cookie flags
  checks/open_redirect.py  open redirect
templates/              Jinja pages: sidebar shell, form, progress, results
static/css/style.css    the whole design, one dark theme
static/js/app.js        progress polling for the running scan view
tests/test_web.py       route, API and export tests
docs/screenshots/       the three screenshots above
```

`DEVELOPER.md` explains what each module does and how the pieces connect.

## Tests

```bash
python3 -m pytest tests -v
```

The suite covers the scan form, target validation, the running and finished views, the status API (counts and recent findings), the 404 paths and both exports. It uses seeded scan results, so it runs without network access and without starting a real scan.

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
