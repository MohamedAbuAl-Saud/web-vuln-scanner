import pytest

from app import app, store
from scanner.models import Finding, PassiveInfo, ScanResult


@pytest.fixture
def client():
    app.config.update(TESTING=True)
    with app.test_client() as test_client:
        yield test_client


def _finding(severity, title, check):
    return Finding(
        check=check,
        title=title,
        severity=severity,
        url="http://example.test/?id=1",
        method="GET",
        parameter="id",
        description="The parameter is reflected without encoding.",
        payload="1'",
        evidence="response contains the payload twice",
        remediation="Use parameterized queries.",
    )


def _seed(scan_id, status="done"):
    result = ScanResult(
        scan_id=scan_id,
        target="http://example.test/",
        final_url="http://example.test/",
        started_at="2026-01-01 00:00:00",
        status=status,
        phase="done" if status == "done" else "testing",
        progress=100 if status == "done" else 40,
        pages_crawled=3,
        forms_found=1,
        points_tested=4,
        duration_seconds=2.5,
        checks_run=["sqli", "xss"],
        options={"depth": 2, "max_pages": 25},
        passive=PassiveInfo(server="nginx", missing_headers=["content-security-policy"]),
    )
    if status == "done":
        result.findings.append(_finding("High", "Error-based SQL injection", "SQL Injection"))
        result.findings.append(_finding("Medium", "Form without anti-CSRF token", "CSRF"))
    store.save(result)
    return result


def test_index_renders_the_scan_form(client):
    response = client.get("/")
    body = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "Scan a target" in body
    assert "SQL Injection" in body
    assert "Mohamed Abu Al-Saud Izzat" in body


def test_invalid_target_is_rejected(client):
    response = client.post("/scan", data={"target": "not a url"})
    assert response.status_code == 400
    assert "alert" in response.get_data(as_text=True)


def test_running_scan_page_shows_progress(client):
    result = _seed("running1", status="running")
    response = client.get(f"/scan/{result.scan_id}")
    body = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "Scanning target" in body
    assert f'data-scan-id="{result.scan_id}"' in body


def test_results_page_lists_findings_and_severity_chart(client):
    result = _seed("done1")
    response = client.get(f"/scan/{result.scan_id}")
    body = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "Error-based SQL injection" in body
    assert "Distribution by severity" in body
    assert "fill-high" in body
    assert "Export HTML" in body


def test_status_api_returns_counts_and_recent_findings(client):
    result = _seed("api1")
    payload = client.get(f"/api/scan/{result.scan_id}").get_json()
    assert payload["status"] == "done"
    assert payload["findings"] == 2
    assert payload["counts"]["High"] == 1
    assert payload["recent"][0]["title"] == "Error-based SQL injection"


def test_unknown_scan_is_404(client):
    assert client.get("/scan/missing").status_code == 404
    assert client.get("/api/scan/missing").status_code == 404


def test_html_export_is_standalone(client):
    result = _seed("export1")
    response = client.get(f"/scan/{result.scan_id}/report.html")
    body = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "text/html" in response.headers["Content-Type"]
    assert "<style>" in body
    assert "<link" not in body
    assert "<script" not in body
    assert "Error-based SQL injection" in body
    assert "2026 Mohamed Abu Al-Saud Izzat. All rights reserved." in body


def test_json_export_has_summary_and_findings(client):
    result = _seed("json1")
    payload = client.get(f"/scan/{result.scan_id}/report.json").get_json()
    assert payload["summary"]["total"] == 2
    assert payload["summary"]["by_severity"]["Medium"] == 1
    assert len(payload["findings"]) == 2
