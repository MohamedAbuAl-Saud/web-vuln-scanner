import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from .checks import Counter, ScanContext
from .checks import csrf, open_redirect, sqli, xss
from .crawler import crawl
from .http_client import ScanSession
from .models import InjectionPoint, ScanResult
from .passive import collect
from .validation import normalize_target

CHECK_MODULES = (sqli, xss, open_redirect)


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _strip_query(url):
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def build_points(crawl_result, target, limit):
    points = []
    seen = set()
    candidates = [target] + crawl_result.pages + crawl_result.links
    for url in candidates:
        params = parse_qsl(urlsplit(url).query, keep_blank_values=True)
        if not params:
            continue
        base = _strip_query(url)
        for name, _ in params:
            key = (base, "GET", name)
            if key in seen:
                continue
            seen.add(key)
            points.append(
                InjectionPoint(
                    url=base,
                    method="GET",
                    param=name,
                    params=dict(params),
                    kind="query",
                    page_url=url,
                )
            )
            if len(points) >= limit:
                return points
    for form in crawl_result.forms:
        if form.method != "POST":
            continue
        data = form.default_data()
        for name in data:
            key = (form.action_url, "POST", name)
            if key in seen:
                continue
            seen.add(key)
            points.append(
                InjectionPoint(
                    url=form.action_url,
                    method="POST",
                    param=name,
                    params=dict(data),
                    kind="form",
                    page_url=form.page_url,
                )
            )
            if len(points) >= limit:
                return points
    return points


def _baseline(session, point):
    response, body, elapsed, error = session.request(
        point.method, point.url, params=dict(point.params) if point.method == "GET" else None,
        data=dict(point.params) if point.method == "POST" else None,
    )
    if response is None:
        return None
    return response.status_code, body, max(elapsed, 0.02)


def execute(result, settings, publish):
    started = time.monotonic()
    deadline = started + settings.max_scan_seconds
    result.status = "running"
    result.phase = "connecting"
    result.started_at = _now()
    publish(result)
    try:
        target = normalize_target(result.target)
        result.target = target
        session = ScanSession(settings)
        response, body, elapsed, error = session.request("GET", target)
        if response is None:
            raise RuntimeError(f"The target did not respond: {error}")
        result.final_url = response.url
        result.passive = collect(response, body)
        result.phase = "crawling"
        result.progress = 8
        publish(result)
        options = result.options or {}
        depth = int(options.get("depth", settings.crawl_depth))
        max_pages = int(options.get("max_pages", settings.max_pages))
        enabled = options.get("checks") or [module.__name__.split(".")[-1] for module in CHECK_MODULES] + ["csrf"]
        modules = [module for module in CHECK_MODULES if module.__name__.split(".")[-1] in enabled]
        crawl_result = crawl(result.final_url, session, depth, max_pages)
        result.pages_crawled = len(crawl_result.pages)
        result.forms_found = len(crawl_result.forms)
        result.phase = "testing"
        result.progress = 25
        publish(result)
        points = build_points(crawl_result, result.final_url, settings.max_points)
        result.checks_run = [module.CHECK for module in modules]
        if "csrf" in enabled:
            result.checks_run.append(csrf.CHECK)
        findings = []
        lock = threading.Lock()
        counter = {"done": 0}
        total = max(1, len(points))

        def worker(point):
            if time.monotonic() > deadline:
                return
            local_session = ScanSession(settings)
            baseline = _baseline(local_session, point)
            if baseline is None:
                return
            status, baseline_body, baseline_elapsed = baseline
            context = ScanContext(
                settings=settings,
                target=result.final_url,
                baseline_status=status,
                baseline_body=baseline_body,
                baseline_elapsed=baseline_elapsed,
                time_budget=budget,
            )
            local_findings = []
            for module in modules:
                try:
                    local_findings.extend(module.run(point, local_session, context))
                except Exception:
                    continue
            with lock:
                findings.extend(local_findings)
                counter["done"] += 1
                result.points_tested = counter["done"]
                result.progress = 25 + int(60 * counter["done"] / total)
                publish(result)

        budget = Counter(settings.max_time_based)
        with ThreadPoolExecutor(max_workers=max(1, settings.max_workers)) as pool:
            list(pool.map(worker, points))
        result.phase = "analysing"
        result.progress = 92
        publish(result)
        context = ScanContext(
            settings=settings,
            target=result.final_url,
            baseline_status=response.status_code,
            baseline_body=body,
            baseline_elapsed=elapsed,
            time_budget=budget,
        )
        if "csrf" in enabled:
            findings.extend(csrf.analyze_forms(crawl_result.forms, session, context))
        if "csrf" in enabled:
            cookie_headers = response.raw.headers.getlist("Set-Cookie") if hasattr(response.raw, "headers") else []
            if not cookie_headers:
                raw_cookie = response.headers.get("Set-Cookie", "")
                cookie_headers = [raw_cookie] if raw_cookie else []
            findings.extend(csrf.analyze_cookies(cookie_headers, context, response.url.startswith("https://")))
        result.findings = findings
        result.status = "done"
        result.phase = "done"
        result.progress = 100
        result.finished_at = _now()
        result.duration_seconds = time.monotonic() - started
        publish(result)
    except Exception as exc:
        result.status = "failed"
        result.phase = "failed"
        result.error = str(exc)
        result.finished_at = _now()
        result.duration_seconds = time.monotonic() - started
        publish(result)
    return result


def start_scan(scan_id, target, options, settings, store):
    result = ScanResult(
        scan_id=scan_id,
        target=target,
        final_url="",
        started_at=_now(),
        options=options,
    )
    store.save(result)
    thread = threading.Thread(
        target=execute,
        args=(result, settings, lambda item: store.save(item)),
        daemon=True,
    )
    thread.start()
    return result
