from ..models import Finding
from .common import send, snippet
from ..payloads import SECURITY_HEADERS

CHECK = "Security Misconfiguration"

HEADER_REMEDIATION = (
    "Send the security headers from the web server or the framework: a Content-Security-Policy, HSTS on HTTPS, "
    "X-Content-Type-Options, X-Frame-Options or frame-ancestors, and a Referrer-Policy."
)

EXPOSED_PATHS = [
    ("/.git/HEAD", ["ref:"], "Git metadata is served", "High"),
    ("/.env", ["APP_KEY=", "DB_PASSWORD="], "environment file is served", "High"),
    ("/server-status", ["Apache Server Status"], "server status page is public", "Medium"),
    ("/phpinfo.php", ["PHP Version"], "phpinfo page is public", "Medium"),
    ("/", ["Index of /"], "directory listing is enabled", "Medium"),
]


def _header_findings(response, context):
    findings = []
    present = {key.lower() for key in response.headers.keys()}
    missing = [header for header in SECURITY_HEADERS if header not in present]
    context.count(CHECK, checks=1)
    if missing:
        findings.append(
            Finding(
                check=CHECK,
                title="Missing security headers",
                severity="Low",
                url=response.url,
                method="GET",
                parameter="response headers",
                description=(
                    "The response does not set the security headers below, so the browser applies no policy for "
                    "framing, content sniffing, referrer leakage or script sources."
                ),
                payload="",
                evidence="missing: " + ", ".join(missing),
                remediation=HEADER_REMEDIATION,
                confidence="high",
            )
        )
    disclosure = []
    if response.headers.get("Server"):
        disclosure.append("Server: " + response.headers["Server"])
    if response.headers.get("X-Powered-By"):
        disclosure.append("X-Powered-By: " + response.headers["X-Powered-By"])
    if disclosure:
        findings.append(
            Finding(
                check=CHECK,
                title="Server version disclosure",
                severity="Info",
                url=response.url,
                method="GET",
                parameter="response headers",
                description="The server names itself and its version, which helps an attacker pick a known exploit.",
                payload="",
                evidence=" | ".join(disclosure),
                remediation="Remove the Server and X-Powered-By headers, or reduce them to a product name without a version.",
                confidence="high",
            )
        )
    return findings


def _cookie_findings(response, context):
    findings = []
    raw_headers = getattr(getattr(response, "raw", None), "headers", None)
    cookies = raw_headers.getlist("Set-Cookie") if raw_headers is not None and hasattr(raw_headers, "getlist") else []
    if not cookies and response.headers.get("Set-Cookie"):
        cookies = [response.headers["Set-Cookie"]]
    context.count(CHECK, checks=1)
    weak = []
    for raw in cookies:
        parts = [item.strip() for item in raw.split(";")]
        name = parts[0].split("=")[0].strip() or "session"
        lowered = [item.lower() for item in parts[1:]]
        problems = []
        if "secure" not in lowered:
            problems.append("no Secure")
        if "httponly" not in lowered:
            problems.append("no HttpOnly")
        if not any(item.startswith("samesite") for item in lowered):
            problems.append("no SameSite")
        if problems:
            weak.append(f"{name}: " + ", ".join(problems))
    if weak:
        findings.append(
            Finding(
                check=CHECK,
                title="Session cookie without protective flags",
                severity="Medium",
                url=response.url,
                method="GET",
                parameter="Set-Cookie",
                description=(
                    "A cookie is set without the flags that keep it away from scripts and cross-site requests, so "
                    "one XSS or one cross-site form can leak or replay the session."
                ),
                payload="",
                evidence=" | ".join(weak),
                remediation="Set Secure, HttpOnly and SameSite=Lax or Strict on every session cookie.",
                confidence="high",
            )
        )
    return findings


def _exposed_files(session, target, context):
    findings = []
    base = target.rstrip("/")
    for path, markers, label, severity in EXPOSED_PATHS:
        context.count(CHECK, checks=1, payloads=1)
        response, body, _, error = session.request("GET", base + path)
        if response is None or error:
            continue
        marker = next((item for item in markers if item in body), "")
        if response.status_code != 200 or not marker:
            continue
        findings.append(
            Finding(
                check=CHECK,
                title="Exposed file or directory listing",
                severity=severity,
                url=base + path,
                method="GET",
                parameter=path,
                description=f"The path {path} is reachable and {label}. It exposes information that should not be public.",
                payload="",
                evidence=f"status 200 | {snippet(body, marker)}",
                remediation="Serve only the application routes, deny dot files and directory indexes, and keep deployment files outside the web root.",
                confidence="high",
            )
        )
    return findings


def scan(session, target, response, context):
    findings = []
    findings.extend(_header_findings(response, context))
    findings.extend(_cookie_findings(response, context))
    findings.extend(_exposed_files(session, target, context))
    return findings
