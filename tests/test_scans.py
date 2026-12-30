import dataclasses
import threading

import pytest
from werkzeug.serving import make_server

from config import get_settings
from scanner.engine import ALL_CLASSES, execute
from scanner.models import ScanResult

from .fixtures.edge_targets import headers_only_app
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
    started = {}
    for name, factory in (
        ("vulnerable", lambda: create_app(hardened=False)),
        ("hardened", lambda: create_app(hardened=True)),
        ("headers", headers_only_app),
    ):
        server = TargetServer(factory())
        server.start()
        started[name] = (server, f"http://127.0.0.1:{server.port}")
    yield {name: url for name, (server, url) in started.items()}
    for server, _ in started.values():
        server.stop()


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
        max_time_based=2,
        max_workers=4,
    )


def run_scan(settings, target, scan_id):
    result = ScanResult(scan_id=scan_id, target=target, final_url="", started_at="", options={"depth": 1, "max_pages": 10})
    execute(result, settings, lambda item: None)
    return result


def class_counts(result):
    return {name: values["findings"] for name, values in result.stats.items()}


def test_vulnerable_target_reports_every_class(settings, targets):
    result = run_scan(settings, targets["vulnerable"], "scan-vulnerable")
    counts = class_counts(result)
    print("\nvulnerable scan:", result.status, len(result.findings), counts)
    assert result.status == "done"
    for name in ("SQL Injection", "Cross-Site Scripting", "CSRF", "Open Redirect", "OS Command Injection",
                 "Path Traversal", "SSRF", "XXE", "Server-Side Template Injection", "Security Misconfiguration"):
        assert counts.get(name, 0) >= 1, name
    assert result.points_tested > 0
    assert result.pages_crawled >= 5


def test_hardened_target_reports_no_vulnerability(settings, targets):
    result = run_scan(settings, targets["hardened"], "scan-hardened")
    counts = class_counts(result)
    print("\nhardened scan:", result.status, len(result.findings), counts)
    assert result.status == "done"
    for name in ("SQL Injection", "Open Redirect", "OS Command Injection",
                 "Path Traversal", "SSRF", "XXE", "Server-Side Template Injection"):
        assert counts.get(name, 0) == 0, name
    assert counts.get("Cross-Site Scripting", 0) == 0
    csrf_titles = {item.title for item in result.findings if item.check == "CSRF"}
    assert csrf_titles <= {"Form without anti-CSRF token"}
    titles = {item.title for item in result.findings}
    assert "Missing security headers" not in titles
    assert "Exposed file or directory listing" not in titles


def test_headers_only_target_is_clean(settings, targets):
    result = run_scan(settings, targets["headers"], "scan-headers")
    counts = class_counts(result)
    print("\nheaders-only scan:", result.status, len(result.findings), counts)
    assert result.status == "done"
    assert result.points_tested == 0
    titles = {item.title for item in result.findings}
    assert "Missing security headers" not in titles
    assert "Session cookie without protective flags" not in titles
    assert "Exposed file or directory listing" not in titles


def test_every_class_is_offered_by_the_engine():
    assert len(ALL_CLASSES) == 10
    assert "misconfig" in ALL_CLASSES
    assert "csrf" in ALL_CLASSES
