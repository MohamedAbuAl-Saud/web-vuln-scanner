import uuid

from flask import Flask, Response, abort, jsonify, redirect, render_template, request, url_for

from config import get_settings
from scanner.engine import start_scan
from scanner.report import render_html, to_json
from scanner.store import ScanStore
from scanner.validation import TargetError, normalize_target

settings = get_settings()
app = Flask(__name__)
app.config["SECRET_KEY"] = settings.secret_key
store = ScanStore(settings.result_ttl)

AVAILABLE_CHECKS = [
    ("sqli", "SQL Injection", "Error, boolean and time based tests across six database families"),
    ("xss", "Cross-Site Scripting", "Reflected, stored and DOM, across five injection contexts"),
    ("csrf", "CSRF", "Token analysis, token-less submissions, SameSite and cookie flags"),
    ("open_redirect", "Open Redirect", "Six bypass shapes, confirmed off-site twice"),
    ("cmdi", "OS Command Injection", "Blind output and time based shell tests with a zero delay control"),
    ("traversal", "Path Traversal / LFI", "Encoding and bypass variants against file parameters"),
    ("ssrf", "SSRF", "Loopback, private ranges and cloud metadata endpoints"),
    ("xxe", "XXE", "File read entities, parameter entities and XInclude"),
    ("ssti", "SSTI", "Engine fingerprinting with a safe arithmetic proof"),
    ("misconfig", "Security Misconfiguration", "Headers, cookie flags, exposed files and directory listing"),
]

ALL_CHECK_KEYS = [key for key, _, _ in AVAILABLE_CHECKS]


def _form_options():
    selected = [key for key in request.form.getlist("checks") if key in ALL_CHECK_KEYS]
    if not selected:
        selected = list(ALL_CHECK_KEYS)
    try:
        depth = max(0, min(4, int(request.form.get("depth", settings.crawl_depth))))
    except ValueError:
        depth = settings.crawl_depth
    try:
        max_pages = max(1, min(200, int(request.form.get("max_pages", settings.max_pages))))
    except ValueError:
        max_pages = settings.max_pages
    return {"checks": selected, "depth": depth, "max_pages": max_pages}


@app.get("/")
def index():
    return render_template(
        "index.html",
        settings=settings,
        checks=AVAILABLE_CHECKS,
        selected=ALL_CHECK_KEYS,
        target="",
        error="",
    )


@app.post("/scan")
def create_scan():
    raw_target = request.form.get("target", "")
    try:
        target = normalize_target(raw_target)
    except TargetError as exc:
        return (
            render_template(
                "index.html",
                settings=settings,
                checks=AVAILABLE_CHECKS,
                selected=ALL_CHECK_KEYS,
                target=raw_target,
                error=str(exc),
            ),
            400,
        )
    scan_id = uuid.uuid4().hex[:12]
    start_scan(scan_id, target, _form_options(), settings, store)
    return redirect(url_for("scan_view", scan_id=scan_id))


@app.get("/scan/<scan_id>")
def scan_view(scan_id):
    result = store.get(scan_id)
    if result is None:
        abort(404)
    if result.status == "running":
        return render_template("progress.html", result=result, settings=settings)
    return render_template(
        "results.html",
        result=result,
        settings=settings,
        findings=result.sorted_findings(),
        counts=result.counts(),
        passive=result.passive,
    )


@app.get("/api/scan/<scan_id>")
def scan_status(scan_id):
    result = store.get(scan_id)
    if result is None:
        return jsonify({"error": "scan not found"}), 404
    return jsonify(
        {
            "scan_id": result.scan_id,
            "status": result.status,
            "phase": result.phase,
            "progress": result.progress,
            "pages_crawled": result.pages_crawled,
            "points_tested": result.points_tested,
            "findings": len(result.findings),
            "counts": result.counts(),
            "recent": [
                {"severity": item.severity, "title": item.title, "check": item.check}
                for item in result.sorted_findings()[:6]
            ],
            "error": result.error,
        }
    )


@app.get("/scan/<scan_id>/report.json")
def download_json(scan_id):
    result = store.get(scan_id)
    if result is None:
        abort(404)
    return Response(
        to_json(result),
        mimetype="application/json",
        headers={"Content-Disposition": f'attachment; filename="scan-{scan_id}.json"'},
    )


@app.get("/scan/<scan_id>/report.html")
def download_html(scan_id):
    result = store.get(scan_id)
    if result is None:
        abort(404)
    return Response(
        render_html(result),
        mimetype="text/html",
        headers={"Content-Disposition": f'attachment; filename="scan-{scan_id}.html"'},
    )


if __name__ == "__main__":
    app.run(host=settings.host, port=settings.port, debug=settings.debug, threaded=True)
