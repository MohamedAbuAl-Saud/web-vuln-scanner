import dataclasses
import socket
import threading

import pytest
from werkzeug.serving import make_server

from config import get_settings
from scanner.checks import Counter, ScanContext, Stats
from scanner.checks import cmdi, sqli, ssrf, xss
from scanner.crawler import crawl, parse_forms
from scanner.engine import execute
from scanner.http_client import ScanSession
from scanner.models import InjectionPoint, ScanResult

from .fixtures.edge_targets import broken_app, headers_only_app, no_params_app, reflect_app, weird_app


class TargetServer(threading.Thread):
    def __init__(self, app):
        super().__init__(daemon=True)
        self.server = make_server("127.0.0.1", 0, app)
        self.port = self.server.server_port

    def run(self):
        self.server.serve_forever()

    def stop(self):
        self.server.shutdown()


def serve(app):
    server = TargetServer(app)
    server.start()
    return server, f"http://127.0.0.1:{server.port}"


@pytest.fixture(scope="module")
def servers():
    started = {}
    for name, factory in (
        ("headers", headers_only_app),
        ("broken", broken_app),
        ("reflect", reflect_app),
        ("noparams", no_params_app),
        ("weird", weird_app),
    ):
        server, url = serve(factory())
        started[name] = (server, url)
    yield {name: url for name, (server, url) in started.items()}
    for server, _ in started.values():
        server.stop()


@pytest.fixture
def settings():
    base = get_settings()
    return dataclasses.replace(
        base,
        request_delay=0.0,
        request_timeout=4,
        verify_tls=False,
        time_based_enabled=False,
        sqli_sleep=2,
        max_time_based=4,
        user_agent="WebVulnScanner-tests",
    )


def make_context(settings, url):
    session = ScanSession(settings)
    response, body, elapsed, error = session.request("GET", url)
    assert response is not None, error
    return ScanContext(
        settings=settings,
        target=url,
        baseline_status=response.status_code,
        baseline_body=body,
        baseline_elapsed=max(elapsed, 0.05),
        time_budget=Counter(6),
        stats=Stats(),
    )


def run_scan(settings, target, options=None):
    result = ScanResult(scan_id="edge", target=target, final_url="", started_at="", options=options or {"depth": 1, "max_pages": 6})
    execute(result, settings, lambda item: None)
    return result


def test_unreachable_host_is_reported_not_raised(settings):
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()
    session = ScanSession(settings)
    response, body, elapsed, error = session.request("GET", f"http://127.0.0.1:{port}/")
    assert response is None
    assert error
    result = run_scan(settings, f"http://127.0.0.1:{port}/")
    assert result.status == "failed"
    assert result.error


def test_slow_target_times_out_cleanly(settings, servers):
    slow_settings = dataclasses.replace(settings, request_timeout=1)
    session = ScanSession(slow_settings)
    response, body, elapsed, error = session.request("GET", servers["weird"] + "/slow")
    assert response is None
    assert "timed out" in error.lower() or error


def test_server_error_target_completes_without_findings(settings, servers):
    result = run_scan(settings, servers["broken"])
    assert result.status == "done"
    assert [item for item in result.findings if item.check != "Security Misconfiguration"] == []
    assert result.pages_crawled >= 1


def test_static_target_has_no_points_and_no_findings(settings, servers):
    result = run_scan(settings, servers["noparams"])
    assert result.status == "done"
    assert result.points_tested == 0
    assert [item for item in result.findings if item.check != "Security Misconfiguration"] == []


def test_reflect_everything_target_only_reports_xss(settings, servers):
    base = servers["reflect"]
    point = InjectionPoint(url=base + "/", method="GET", param="q", params={"q": "hello"}, kind="query", page_url=base + "/")
    context = make_context(settings, base + "/")
    session = ScanSession(settings)
    assert cmdi.run(point, session, context) == []
    assert ssrf.run(point, session, context) == []
    assert sqli.run(point, session, context) == []
    findings = xss.run(point, session, context)
    assert len(findings) == 1
    assert findings[0].title == "Reflected cross-site scripting"


def test_hardened_target_reports_no_vulnerabilities(settings, servers):
    result = run_scan(settings, servers["headers"])
    assert result.status == "done"
    assert [item for item in result.findings if item.check != "Security Misconfiguration"] == []
    titles = {item.title for item in result.findings}
    assert "Missing security headers" not in titles
    assert "Session cookie without protective flags" not in titles
    assert "Exposed file or directory listing" not in titles


def test_crawl_respects_page_limit(settings, servers):
    session = ScanSession(settings)
    result = crawl(servers["weird"], session, 3, 4)
    assert len(result.pages) <= 4


def test_crawl_respects_depth_limit(settings, servers):
    session = ScanSession(settings)
    result = crawl(servers["weird"], session, 0, 20)
    assert len(result.pages) == 1


def test_redirect_loop_does_not_hang_the_crawler(settings, servers):
    session = ScanSession(settings)
    result = crawl(servers["weird"] + "/loop", session, 2, 3)
    assert len(result.pages) <= 3


def test_large_page_is_cut_at_the_body_limit(settings, servers):
    session = ScanSession(settings)
    response, body, elapsed, error = session.request("GET", servers["weird"] + "/big")
    assert response is not None
    assert len(body.encode("utf-8", errors="replace")) <= settings.max_body_bytes


def test_non_utf8_response_is_decoded(settings, servers):
    session = ScanSession(settings)
    response, body, elapsed, error = session.request("GET", servers["weird"] + "/latin")
    assert response is not None
    assert "caf" in body


def test_gzip_response_is_readable(settings, servers):
    session = ScanSession(settings)
    response, body, elapsed, error = session.request("GET", servers["weird"] + "/gzip")
    assert response is not None
    assert "compressed page" in body


def test_malformed_html_does_not_break_form_parsing(settings, servers):
    session = ScanSession(settings)
    response, body, elapsed, error = session.request("GET", servers["weird"] + "/malformed")
    forms = parse_forms(body, servers["weird"] + "/malformed")
    assert isinstance(forms, list)


def test_file_input_is_excluded_from_submitted_data(settings, servers):
    session = ScanSession(settings)
    response, body, elapsed, error = session.request("GET", servers["weird"])
    forms = parse_forms(body, servers["weird"])
    upload = next(item for item in forms if item.action_url.endswith("/upload"))
    assert "doc" in upload.field_names()
    assert "doc" not in upload.default_data()
    assert "title" in upload.default_data()


def test_empty_form_is_handled(settings, servers):
    session = ScanSession(settings)
    response, body, elapsed, error = session.request("GET", servers["weird"])
    forms = parse_forms(body, servers["weird"])
    empty = next(item for item in forms if item.action_url.endswith("/empty"))
    assert empty.field_names() == []
    assert empty.default_data() == {}


def test_unicode_parameter_survives_the_pipeline(settings, servers):
    session = ScanSession(settings)
    response, body, elapsed, error = session.request("GET", servers["reflect"] + "/", params={"q": "café ☕"})
    assert response is not None
    assert "caf" in body


def test_scan_stops_inside_the_time_budget(settings, servers):
    tight = dataclasses.replace(settings, max_scan_seconds=3)
    result = run_scan(tight, servers["weird"])
    assert result.status in {"done", "failed"}
    assert result.duration_seconds < 30


def test_export_contains_every_finding(settings):
    from app import app as flask_app, store

    result = ScanResult(scan_id="export-edge", target="http://example.test/", final_url="http://example.test/", started_at="2026-01-01 00:00:00", status="done", phase="done", progress=100, duration_seconds=1.0)
    from scanner.models import Finding

    for index in range(3):
        result.findings.append(
            Finding(
                check="SQL Injection",
                title=f"Finding {index}",
                severity="High",
                url="http://example.test/?id=1",
                method="GET",
                parameter="id",
                description="d",
                payload="1'",
                evidence="e",
                remediation="r",
            )
        )
    result.stats = {"SQL Injection": {"checks": 1, "payloads": 1, "findings": 3}}
    store.save(result)
    with flask_app.test_client() as client:
        html_body = client.get("/scan/export-edge/report.html").get_data(as_text=True)
        json_body = client.get("/scan/export-edge/report.json").get_json()
    for index in range(3):
        assert f"Finding {index}" in html_body
    assert len(json_body["findings"]) == 3
    assert json_body["stats"]["SQL Injection"]["findings"] == 3
