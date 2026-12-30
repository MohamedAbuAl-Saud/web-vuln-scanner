import dataclasses
import threading

import pytest
from werkzeug.serving import make_server

from config import get_settings
from scanner.checks import Counter, ScanContext, Stats
from scanner.checks import cmdi, csrf, misconfig, open_redirect, sqli, ssrf, ssti, traversal, xss, xxe
from scanner.crawler import parse_forms
from scanner.http_client import ScanSession
from scanner.models import InjectionPoint

from .fixtures.vulnerable_target import create_app


class TargetServer(threading.Thread):
    def __init__(self, app):
        super().__init__(daemon=True)
        self.server = make_server("127.0.0.1", 0, app)
        self.port = self.server.server_port

    def run(self):
        self.server.serve_forever()

    def stop(self):
        self.server.shutdown()


@pytest.fixture(scope="module")
def targets():
    vulnerable = TargetServer(create_app(hardened=False))
    hardened = TargetServer(create_app(hardened=True))
    vulnerable.start()
    hardened.start()
    yield {
        "vuln": f"http://127.0.0.1:{vulnerable.port}",
        "safe": f"http://127.0.0.1:{hardened.port}",
    }
    vulnerable.stop()
    hardened.stop()


@pytest.fixture
def settings():
    base = get_settings()
    return dataclasses.replace(
        base,
        request_delay=0.0,
        request_timeout=5,
        verify_tls=False,
        time_based_enabled=False,
        sqli_sleep=2,
        max_time_based=8,
        user_agent="WebVulnScanner-tests",
    )


@pytest.fixture
def slow_settings(settings):
    return dataclasses.replace(settings, time_based_enabled=True, sqli_sleep=2)


def make_context(settings, url, pages=None):
    session = ScanSession(settings)
    response, body, elapsed, error = session.request("GET", url)
    assert response is not None, error
    return ScanContext(
        settings=settings,
        target=url,
        baseline_status=response.status_code,
        baseline_body=body,
        baseline_elapsed=max(elapsed, 0.05),
        time_budget=Counter(8),
        stats=Stats(),
        pages=pages or [],
    )


def make_point(base, path, param, value):
    url = base + path
    return InjectionPoint(url=url, method="GET", param=param, params={param: value}, kind="query", page_url=url)


def run_check(module, settings, base, path, param, value):
    point = make_point(base, path, param, value)
    context = make_context(settings, point.url)
    session = ScanSession(settings)
    return module.run(point, session, context), context


def test_sqli_true_positive(settings, targets):
    findings, _ = run_check(sqli, settings, targets["vuln"], "/sqli-error", "id", "1")
    assert len(findings) == 1
    assert findings[0].title == "Error-based SQL injection"
    assert findings[0].severity == "High"


def test_sqli_false_positive(settings, targets):
    findings, _ = run_check(sqli, settings, targets["safe"], "/sqli-safe", "id", "1")
    assert findings == []


def test_xss_reflected_true_positive(settings, targets):
    findings, _ = run_check(xss, settings, targets["vuln"], "/xss-reflect", "q", "hello")
    assert len(findings) == 1
    assert findings[0].title == "Reflected cross-site scripting"


def test_xss_reflected_false_positive(settings, targets):
    findings, _ = run_check(xss, settings, targets["safe"], "/xss-encoded", "q", "hello")
    assert findings == []


def test_xss_stored_true_positive(settings, targets):
    url = targets["vuln"] + "/xss-stored"
    session = ScanSession(settings)
    response, body, _, _ = session.request("GET", url)
    forms = parse_forms(body, url)
    context = make_context(settings, url, pages=[url])
    findings = xss.scan_stored(forms, session, context)
    assert len(findings) == 1
    assert findings[0].title == "Stored cross-site scripting"


def test_xss_stored_false_positive(settings, targets):
    url = targets["safe"] + "/xss-stored-safe"
    session = ScanSession(settings)
    response, body, _, _ = session.request("GET", url)
    forms = parse_forms(body, url)
    context = make_context(settings, url, pages=[url])
    assert xss.scan_stored(forms, session, context) == []


def test_xss_dom_true_positive(settings, targets):
    url = targets["vuln"] + "/xss-dom"
    session = ScanSession(settings)
    context = make_context(settings, url, pages=[url])
    findings = xss.scan_dom(session, [url], context)
    assert len(findings) == 1
    assert findings[0].title == "DOM cross-site scripting sink"


def test_xss_dom_false_positive(settings, targets):
    url = targets["safe"] + "/xss-dom-safe"
    session = ScanSession(settings)
    context = make_context(settings, url, pages=[url])
    assert xss.scan_dom(session, [url], context) == []


def test_csrf_true_positive(settings, targets):
    url = targets["vuln"] + "/csrf-unsafe"
    session = ScanSession(settings)
    response, body, _, _ = session.request("GET", url)
    forms = parse_forms(body, url)
    context = make_context(settings, url)
    findings = csrf.analyze_forms(forms, session, context)
    assert any("CSRF" in item.title for item in findings)


def test_csrf_false_positive(settings, targets):
    url = targets["safe"] + "/csrf-safe"
    session = ScanSession(settings)
    response, body, _, _ = session.request("GET", url)
    forms = parse_forms(body, url)
    context = make_context(settings, url)
    findings = csrf.analyze_forms(forms, session, context)
    assert findings == []


def test_open_redirect_true_positive(settings, targets):
    findings, _ = run_check(open_redirect, settings, targets["vuln"], "/redirect", "next", "/home")
    assert len(findings) == 1
    assert findings[0].title == "Open redirect"


def test_open_redirect_false_positive(settings, targets):
    findings, _ = run_check(open_redirect, settings, targets["safe"], "/redirect-safe", "next", "/home")
    assert findings == []


def test_command_injection_true_positive(settings, targets):
    findings, _ = run_check(cmdi, settings, targets["vuln"], "/cmdi", "host", "example.com")
    assert len(findings) == 1
    assert findings[0].title == "OS command injection"


def test_command_injection_false_positive(settings, targets):
    findings, _ = run_check(cmdi, settings, targets["safe"], "/cmdi-safe", "host", "example.com")
    assert findings == []


def test_command_injection_time_based_true_positive(slow_settings, targets):
    findings, _ = run_check(cmdi, slow_settings, targets["vuln"], "/cmdi-time", "host", "example.com")
    assert len(findings) == 1
    assert findings[0].title == "Blind OS command injection (time based)"


def test_command_injection_time_based_false_positive(slow_settings, targets):
    findings, _ = run_check(cmdi, slow_settings, targets["safe"], "/cmdi-time-safe", "host", "example.com")
    assert findings == []


def test_traversal_true_positive(settings, targets):
    findings, _ = run_check(traversal, settings, targets["vuln"], "/file", "path", "readme.txt")
    assert len(findings) == 1
    assert findings[0].title == "Path traversal"


def test_traversal_false_positive(settings, targets):
    findings, _ = run_check(traversal, settings, targets["safe"], "/file-safe", "path", "readme.txt")
    assert findings == []


def test_ssrf_true_positive(settings, targets):
    findings, _ = run_check(ssrf, settings, targets["vuln"], "/fetch", "url", "https://example.com")
    assert len(findings) == 1
    assert findings[0].title == "Server-side request forgery"


def test_ssrf_false_positive(settings, targets):
    findings, _ = run_check(ssrf, settings, targets["safe"], "/fetch-safe", "url", "https://example.com")
    assert findings == []


def test_xxe_true_positive(settings, targets):
    url = targets["vuln"] + "/xml"
    point = InjectionPoint(url=url, method="POST", param="xml", params={"xml": ""}, kind="form", page_url=url)
    context = make_context(settings, url)
    findings = xxe.run(point, ScanSession(settings), context)
    assert len(findings) == 1
    assert findings[0].title == "XML external entity injection"


def test_xxe_false_positive(settings, targets):
    url = targets["safe"] + "/xml-safe"
    point = InjectionPoint(url=url, method="POST", param="xml", params={"xml": ""}, kind="form", page_url=url)
    context = make_context(settings, url)
    assert xxe.run(point, ScanSession(settings), context) == []


def test_ssti_true_positive(settings, targets):
    findings, _ = run_check(ssti, settings, targets["vuln"], "/render", "name", "guest")
    assert len(findings) == 1
    assert findings[0].title == "Server-side template injection"


def test_ssti_false_positive(settings, targets):
    findings, _ = run_check(ssti, settings, targets["safe"], "/render-safe", "name", "guest")
    assert findings == []


def test_misconfiguration_true_positive(settings, targets):
    base = targets["vuln"]
    session = ScanSession(settings)
    response, body, elapsed, _ = session.request("GET", base + "/misconfig")
    context = make_context(settings, base)
    findings = misconfig.scan(session, base, response, context)
    titles = {item.title for item in findings}
    assert "Missing security headers" in titles
    assert "Session cookie without protective flags" in titles
    assert "Exposed file or directory listing" in titles


def test_misconfiguration_false_positive(settings, targets):
    base = targets["safe"]
    session = ScanSession(settings)
    response, body, elapsed, _ = session.request("GET", base + "/misconfig-safe")
    context = make_context(settings, base)
    findings = misconfig.scan(session, base, response, context)
    titles = {item.title for item in findings}
    assert "Missing security headers" not in titles
    assert "Session cookie without protective flags" not in titles
    assert "Exposed file or directory listing" not in titles


def test_every_class_records_checks_and_payloads(settings, targets):
    findings, context = run_check(sqli, settings, targets["vuln"], "/sqli-error", "id", "1")
    snapshot = context.stats.snapshot()
    entry = snapshot["SQL Injection"]
    assert entry["checks"] >= 1
    assert entry["payloads"] >= 1
    context.finding("SQL Injection", len(findings))
    assert context.stats.snapshot()["SQL Injection"]["findings"] == 1
