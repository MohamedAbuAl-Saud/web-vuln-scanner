# Developer notes

This file explains how the scanner is put together, what every file is responsible for, and where to change things. Read it before editing code.

## The idea in one paragraph

The Flask app takes a URL, starts a scan in a background thread, and shows progress while it works. The scan fetches the target, crawls a small part of the site, builds a list of injection points (query parameters and form fields), runs the four checks against every point, and collects findings. Each finding carries the payload, a line of evidence and a fix. Results live in memory for an hour, so the results page and the two export routes can read them without rescanning.

## Request flow

1. `GET /` shows the form. The checkboxes, depth and page limit come from `AVAILABLE_CHECKS` in `app.py` and the settings in `config.py`.
2. `POST /scan` validates the URL with `scanner/validation.py`, creates a scan id, saves an empty result in the store and starts a thread that runs `scanner/engine.py:execute`. The browser is redirected to `/scan/<id>`.
3. `/scan/<id>` shows the progress page while the scan runs. `static/js/app.js` polls `/api/scan/<id>` every 1.2 seconds and reloads the page when the status becomes `done` or `failed`.
4. When the scan is done the same route renders `templates/results.html` with the findings, the severity counters and the passive information.
5. `/scan/<id>/report.json` and `/scan/<id>/report.html` build the exports from the same stored object through `scanner/report.py`.

## File by file

### `app.py`

The Flask layer only. Routes, form parsing, redirects, exports. It does not scan anything itself. If you add a page or an export format, this is the file. `_form_options()` reads the checkboxes, depth and page limit from the form and falls back to `.env` values when a field is missing.

### `config.py`

Reads `.env` once through `python-dotenv` and returns a frozen `Settings` object with typed values. `_int`, `_float` and `_bool` keep a bad value in `.env` from crashing the app: they fall back to the default. Add a new setting here and it becomes available everywhere through `get_settings()`.

### `scanner/engine.py`

The pipeline. `execute()` does the work in this order: validate the target, fetch the first page, collect passive information, crawl, build injection points, test points in a thread pool, analyse forms and cookies, store findings. `start_scan()` creates the result object and the thread.

Two things matter here. First, every worker gets its own `ScanSession` so cookies and rate limiting stay separate. Second, the worker takes a baseline request for its point before injecting anything; that baseline is what the checks compare against, which is why the false positive rate stays low.

`build_points()` turns URLs and form fields into `InjectionPoint` objects, and the `MAX_INJECTION_POINTS` setting caps how many it produces so a large site cannot run forever.

### `scanner/crawler.py`

Breadth first crawl limited by depth and page count. It stays on the same host, skips images, stylesheets, scripts and other binary files, collects `a href` links, and parses every form into a `FormInfo` object with its action, method, fields and token field. `detect_token_field()` looks for the usual names: csrf, xsrf, token, authenticity, nonce and similar.

### `scanner/http_client.py`

`ScanSession` wraps `requests.Session` and adds three things: a shared user agent, a `RateLimiter` that keeps a minimum gap between requests, and a body cap (`MAX_BODY_BYTES`) so a huge page cannot eat memory. `request()` returns a tuple: response, body text, elapsed seconds and an error string. Checks never raise on a failed request, they just skip that payload.

### `scanner/models.py`

Plain data classes: `Severity`, `Finding`, `InjectionPoint`, `FormInfo`, `PassiveInfo`, `CrawlResult` and `ScanResult`. `ScanResult.to_dict()` is the single source of truth for the JSON export, so a new field on a finding appears in the export automatically.

### `scanner/payloads.py`

Every payload and signature in one place: SQL error signatures per database, error payloads, boolean pairs, time based payloads with their zero delay controls, XSS payloads per context, redirect parameter names and payloads, token name patterns, and the security header list used for passive information. Tune detection here, not inside the checks.

### `scanner/checks/sqli.py`

Three detectors, run in that order and stopping at the first hit for a point:

- `_stable_error()` sends quote style payloads, matches the response against the database error signatures, and requires the same signature on a second request. A signature that already exists in the clean baseline is ignored, and generic signatures are marked medium confidence.
- `_boolean()` sends a true condition and a false condition, compares the two responses by text similarity, requires the original request to sit closer to the true branch, and requires the same similarity on a repeated run.
- `_time_based()` sends a sleep payload, needs the delay twice, and needs the zero delay version of the same payload to answer fast. The shared `Counter` from `scanner/checks/__init__.py` caps how many time based attempts a scan may spend.

### `scanner/checks/xss.py`

First a unique marker is sent to see whether the parameter is reflected at all, and whether it lands in a comment. `_context()` then decides whether the reflection sits in the HTML body, an attribute, a script block or a tag, and the matching payload list is used. A finding needs the raw payload string in the body on two separate responses, so an escaped reflection never counts.

### `scanner/checks/csrf.py`

`analyze_forms()` walks the crawled forms. A form with a token field gets its token fetched in two fresh sessions and compared; identical values mean a static token. A POST form without a token is probed with its own default values, and the result decides between High (the server accepted it) and Medium (rejected, or the probe was skipped because the form looked destructive). GET forms with state changing field names are flagged low. `analyze_cookies()` reads `Set-Cookie` headers and reports session cookies without SameSite, Secure or HttpOnly.

### `scanner/checks/open_redirect.py`

Only parameters with a redirect style name or a URL style value are tried. A payload counts when the response is a 3xx and the `Location` header host is the external canary host, confirmed on a second request. Same host redirects are ignored.

### `scanner/passive.py`

Builds the passive information block from the first response: server and powered by headers, missing security headers, cookie flags and a short list of technologies detected from the HTML.

### `scanner/report.py`

`to_json()` dumps `ScanResult.to_dict()`. `render_html()` builds a standalone report with inline CSS and no external assets, so the exported file opens anywhere without the app. It follows the same design as the dashboard: a KPI row, the severity distribution chart built from divs, colour-coded finding cards and the author footer.

### `scanner/store.py`

An in-memory dictionary with a lock and a time to live. Scans disappear after `RESULT_TTL_SECONDS`. If you need scans to survive a restart, replace this module with a database or a file store; the rest of the app only uses `save()` and `get()`.

### `scanner/validation.py`

Normalises the target: adds a scheme when missing, accepts only http and https, rejects an invalid port, and resolves the hostname so a typo fails before the scan starts.

### `templates/` and `static/`

`base.html` is the shell: a fixed sidebar with the brand, the contextual navigation and the author block, then a sticky top bar with the breadcrumb and the status chip, the legal banner, the content slot and the footer. `index.html` is the scan form, `progress.html` the live progress view (percent, bar, phase stepper, live counters, confirmed findings), `results.html` the findings view (KPI row, severity chart, colour-coded cards, passive panel).

`static/css/style.css` is the whole design: one dark palette defined as custom properties at the top, severity colours per level, and the components the three pages share. `static/js/app.js` only polls `/api/scan/<id>` and updates the progress view; the API returns `counts` and the six most recent findings so the page can list them while the scan runs.

### `tests/`

`tests/test_web.py` seeds scan results into the store and exercises the routes, the status API and both exports without network access.

## Adding a new check

1. Create `scanner/checks/your_check.py` with `CHECK`, a `run(point, session, context)` function returning a list of `Finding`, and the same confirmation habit: two signals before a finding.
2. Add payloads or patterns to `scanner/payloads.py`.
3. Register the module in `CHECK_MODULES` in `scanner/engine.py` and add an entry to `AVAILABLE_CHECKS` in `app.py` so it appears in the form.
4. Keep the finding evidence short and concrete: what was sent, what came back, why it proves the issue.

## Changing limits and behaviour

- Speed and load: `MAX_WORKERS`, `REQUEST_DELAY`, `REQUEST_TIMEOUT`.
- Coverage: `CRAWL_DEPTH`, `MAX_PAGES`, `MAX_INJECTION_POINTS`.
- Time based SQL injection: `TIME_BASED_ENABLED`, `SQLI_SLEEP_SECONDS`, `MAX_TIME_BASED_TESTS`.
- CSRF probing: `CSRF_ACTIVE_PROBE`. Turn it off if you do not want the scanner to submit forms at all; forms without a token will then be reported at medium confidence from the markup alone.
- Total scan ceiling: `MAX_SCAN_SECONDS`.

## Things to keep in mind

- The store is in memory and single process. Do not run the app with multiple workers unless you replace `scanner/store.py`.
- The CSRF probe sends a real POST with the form's default values. That is why forms whose action or field names look destructive are skipped.
- `VERIFY_TLS` is false by default so self signed targets can be scanned. Turn it on when you scan production sites.
- Every finding must stay explainable from its own evidence line. If a check cannot show evidence, it should not report.
