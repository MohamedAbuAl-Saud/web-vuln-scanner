from urllib.parse import urlsplit

from ..models import Finding
from ..payloads import REDIRECT_PARAM_NAMES, REDIRECT_PAYLOADS

CHECK = "Open Redirect"
TITLE = "Open redirect"
CANARY_HOST = "www.example.com"

REMEDIATION = (
    "Do not take redirect destinations directly from user input. Accept only relative paths or map an allowlist of "
    "known destinations, and reject values that contain a scheme or a protocol-relative prefix."
)


def _send(session, point, value):
    params = dict(point.params)
    params[point.param] = value
    if point.method == "POST":
        return session.request("POST", point.url, data=params, allow_redirects=False)
    return session.request("GET", point.url, params=params, allow_redirects=False)


def _location_host(location):
    value = (location or "").strip()
    if not value:
        return ""
    if value.startswith("//"):
        value = "http:" + value
    try:
        return (urlsplit(value).hostname or "").lower()
    except ValueError:
        return ""


def _external(location):
    host = _location_host(location)
    return host == CANARY_HOST or host.endswith("." + CANARY_HOST)


def _interesting(point):
    name = point.param.lower()
    if name in REDIRECT_PARAM_NAMES:
        return True
    value = str(point.params.get(point.param, "")).strip().lower()
    return value.startswith(("http://", "https://", "/", "//"))


def run(point, session, context):
    findings = []
    if not _interesting(point):
        return findings
    context.count(CHECK, checks=1)
    context.count(CHECK, payloads=1)
    baseline_response, _, _, baseline_error = _send(session, point, point.params.get(point.param, ""))
    if baseline_response is not None and not baseline_error:
        if _external(baseline_response.headers.get("Location", "")):
            return findings
    for payload in REDIRECT_PAYLOADS:
        context.count(CHECK, payloads=1)
        response, body, _, error = _send(session, point, payload)
        if response is None or error:
            continue
        if response.status_code not in {301, 302, 303, 307, 308}:
            continue
        location = response.headers.get("Location", "")
        if not _external(location):
            continue
        context.count(CHECK, payloads=1)
        confirm, confirm_body, _, confirm_error = _send(session, point, payload)
        if confirm is None or confirm_error:
            continue
        if confirm.status_code not in {301, 302, 303, 307, 308}:
            continue
        confirm_location = confirm.headers.get("Location", "")
        if not _external(confirm_location):
            continue
        findings.append(
            Finding(
                check=CHECK,
                title=TITLE,
                severity="Medium",
                url=point.url,
                method=point.method,
                parameter=point.param,
                description=(
                    "The parameter controls the redirect target and the server answers with a redirect to an external "
                    "host. Attackers use this to send victims to a lookalike page from a link that starts on the "
                    "trusted domain."
                ),
                payload=payload,
                evidence=(
                    f"status {response.status_code} | Location: {location} | "
                    f"confirmed twice with Location: {confirm_location}"
                ),
                remediation=REMEDIATION,
                confidence="high",
            )
        )
        break
    return findings
