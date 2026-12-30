import html as html_module

from ..models import Finding
from .common import send, snippet

CHECK = "SSRF"

REMEDIATION = (
    "Allowlist the hosts and schemes a server side request may use, block loopback, link local and metadata "
    "addresses, and never fetch a URL supplied by the client without validation."
)

PAYLOADS = [
    "http://127.0.0.1/",
    "http://127.0.0.1:80/",
    "http://localhost/",
    "http://127.1/",
    "http://2130706433/",
    "http://0.0.0.0/",
    "http://[::1]/",
    "http://169.254.169.254/latest/meta-data/",
    "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
    "http://metadata.google.internal/computeMetadata/v1/",
]

MARKERS = [
    "ami-",
    "security-credentials",
    "computemetadata",
    "metadata.google.internal",
    "ssrf-canary",
    "localhost-canary",
    "root:x:0:0:",
]

URL_WORDS = ("url", "uri", "link", "src", "source", "image", "img", "fetch", "proxy", "webhook", "callback", "feed", "host", "domain", "site", "target", "dest", "next", "path", "file", "page")


def _interesting(point):
    name = point.param.lower()
    if any(word in name for word in URL_WORDS):
        return True
    value = str(point.params.get(point.param, "")).strip().lower()
    return value.startswith(("http://", "https://", "//"))


def run(point, session, context):
    if not _interesting(point):
        return []
    context.count(CHECK, checks=1)
    baseline = (context.baseline_body or "").lower()
    for payload in PAYLOADS:
        context.count(CHECK, payloads=1)
        response, body, _, error = send(session, point, payload)
        if response is None or error:
            continue
        lowered = html_module.unescape(body).replace(payload, "").lower()
        matched = next((marker for marker in MARKERS if marker in lowered and marker not in baseline), "")
        if not matched:
            continue
        context.count(CHECK, payloads=1)
        confirm, confirm_body, _, confirm_error = send(session, point, payload)
        if confirm is None or confirm_error or matched not in html_module.unescape(confirm_body).replace(payload, "").lower():
            continue
        return [
            Finding(
                check=CHECK,
                title="Server-side request forgery",
                severity="High",
                url=point.url,
                method=point.method,
                parameter=point.param,
                description=(
                    "The parameter is fetched by the server. Pointing it at an internal address returns internal "
                    "content in the response, twice in a row, so the server will reach hosts the client cannot."
                ),
                payload=payload,
                evidence=f"internal marker {matched} returned twice | response: {snippet(body, matched)}",
                remediation=REMEDIATION,
                confidence="high",
            )
        ]
    return []
