import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from .checks import Counter, ScanContext, Stats
from .checks import cmdi, csrf, misconfig, open_redirect, sqli, ssrf, ssti, traversal, xss, xxe
from .crawler import crawl
from .http_client import ScanSession
from .models import InjectionPoint, ScanResult
from .passive import collect
from .validation import normalize_target

CHECK_MODULES = (sqli, xss, open_redirect, cmdi, traversal, ssrf, xxe, ssti)

CLASS_SCANS = ("csrf", "misconfig")

ALL_CLASSES = [module.__name__.split(".")[-1] for module in CHECK_MODULES] + list(CLASS_SCANS)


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
        data = form.default_data()
        for name in data:
            key = (form.action_url, form.method, name)
            if key in seen:
                continue
            seen.add(key)
            points.append(
                InjectionPoint(
                    url=form.action_url,
                    method=form.method,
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
        enabled = options.get("checks") or list(ALL_CLASSES)
        modules = [module for module in CHECK_MODULES if module.__name__.split(".")[-1] in enabled]
        crawl_result = crawl(result.final_url, session, depth, max_pages)
        result.pages_crawled = len(crawl_result.pages)
        result.forms_found = len(crawl_result.forms)
        result.phase = "testing"
        result.progress = 25
        publish(result)
        points = build_points(crawl_result, result.final_url, settings.max_points)
        stats = Stats()
        classes_run = [module.CHECK for module in modules]
        if "csrf" in enabled:
            classes_run.append(csrf.CHECK)
        if "misconfig" in enabled:
            classes_run.append(misconfig.CHECK)
        result.checks_run = classes_run
        findings = []
        lock = threading.Lock()
        counter = {"done": 0}
        total = max(1, len(points))
        budget = Counter(settings.max_time_based)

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
                stats=stats,
                pages=list(crawl_result.pages),
            )
            local_findings = []
            for module in modules:
                try:
                    local_findings.extend(module.run(point, local_session, context))
                except Exception:
                    continue
            with lock:
                findings.extend(local_findings)
                for item in local_findings:
                    stats.finding(item.check)
                counter["done"] += 1
                result.points_tested = counter["done"]
                result.progress = 25 + int(55 * counter["done"] / total)
                result.stats = stats.snapshot()
                publish(result)

        with ThreadPoolExecutor(max_workers=max(1, settings.max_workers)) as pool:
            list(pool.map(worker, points))
        result.phase = "analysing"
        result.progress = 85
        result.stats = stats.snapshot()
        publish(result)
        context = ScanContext(
            settings=settings,
            target=result.final_url,
            baseline_status=response.status_code,
            baseline_body=body,
            baseline_elapsed=elapsed,
            time_budget=budget,
            stats=stats,
            pages=list(crawl_result.pages),
        )
        class_findings = []
        if "xss" in enabled:
            class_findings.extend(xss.scan_stored(crawl_result.forms, session, context))
            class_findings.extend(xss.scan_dom(session, crawl_result.pages, context))
        if "csrf" in enabled:
            class_findings.extend(csrf.analyze_forms(crawl_result.forms, session, context))
            cookie_headers = []
            raw_headers = getattr(getattr(response, "raw", None), "headers", None)
            if raw_headers is not None and hasattr(raw_headers, "getlist"):
                cookie_headers = raw_headers.getlist("Set-Cookie")
            if not cookie_headers and response.headers.get("Set-Cookie"):
                cookie_headers = [response.headers["Set-Cookie"]]
            class_findings.extend(csrf.analyze_cookies(cookie_headers, context, response.url.startswith("https://")))
        if "misconfig" in enabled:
            class_findings.extend(misconfig.scan(session, result.final_url, response, context))
        for item in class_findings:
            stats.finding(item.check)
        findings.extend(class_findings)
        result.findings = findings
        result.stats = stats.snapshot()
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
