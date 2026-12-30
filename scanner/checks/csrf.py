from bs4 import BeautifulSoup

from ..http_client import ScanSession
from ..models import Finding
from ..payloads import STATE_PARAM_NAMES

CHECK = "CSRF"
TITLE_MISSING = "Form without anti-CSRF token"
TITLE_STATIC = "Static anti-CSRF token"
TITLE_GET = "State-changing request over GET"
TITLE_COOKIE = "Session cookie without SameSite"

REMEDIATION = (
    "Issue a per-session unpredictable token, send it in a hidden field or custom header, validate it on the server "
    "for every state-changing request, and set SameSite=Lax or Strict on session cookies."
)

ERROR_MARKERS = [
    "invalid", "incorrect", "error", "failed", "required", "denied", "forbidden", "unauthorized",
    "not allowed", "must be", "please enter", "try again", "wrong",
]

SEARCH_FIELDS = {"q", "s", "search", "query", "keyword", "keywords", "term"}
SESSION_HINTS = ("session", "sess", "sid", "auth", "token", "jsessionid", "phpsessid", "laravel")


def _extract_token(body, field_name):
    soup = BeautifulSoup(body, "html.parser")
    for element in soup.find_all("input"):
        if element.get("name") == field_name:
            return element.get("value") or ""
    return ""


def _search_like(form):
    text_fields = [
        item["name"].lower()
        for item in form.fields
        if item.get("type") in {"text", "search"} and item.get("name")
    ]
    return bool(text_fields) and all(name in SEARCH_FIELDS for name in text_fields)


def _accepted(response, body):
    if response is None:
        return False
    if response.status_code in {200, 201, 202, 204, 302, 303}:
        lowered = body.lower()
        return not any(marker in lowered for marker in ERROR_MARKERS)
    return False


def _probe_without_token(form, session, settings):
    data = form.default_data()
    response, body, _, error = session.request("POST", form.action_url, data=data)
    if error:
        return None
    return _accepted(response, body)


def _token_identity(form, settings):
    first_session = ScanSession(settings)
    second_session = ScanSession(settings)
    first_response, first_body, _, first_error = first_session.request("GET", form.page_url)
    second_response, second_body, _, second_error = second_session.request("GET", form.page_url)
    if first_error or second_error:
        return "", ""
    return _extract_token(first_body, form.token_field), _extract_token(second_body, form.token_field)


def analyze_forms(forms, session, context):
    findings = []
    context.count(CHECK, checks=1, payloads=len(forms))
    settings = context.settings
    seen = set()
    for form in forms:
        signature = (form.action_url, form.method, tuple(sorted(form.field_names())))
        if signature in seen:
            continue
        seen.add(signature)
        if form.method == "POST" and _search_like(form):
            continue
        if form.method == "POST":
            if form.token_field:
                first_token, second_token = _token_identity(form, settings)
                if first_token and second_token and first_token == second_token:
                    findings.append(
                        Finding(
                            check=CHECK,
                            title=TITLE_STATIC,
                            severity="Medium",
                            url=form.action_url,
                            method="POST",
                            parameter=form.token_field,
                            description=(
                                "The form carries an anti-CSRF field, but the value is identical in two independent "
                                "sessions, so an attacker can reuse one token for every victim."
                            ),
                            payload="",
                            evidence=f"token field {form.token_field} returned {first_token[:24]} in both fresh sessions",
                            remediation=REMEDIATION,
                            confidence="high",
                        )
                    )
                continue
            accepted = None
            if settings.csrf_active_probe and not form.risky:
                accepted = _probe_without_token(form, session, settings)
            if accepted:
                findings.append(
                    Finding(
                        check=CHECK,
                        title=TITLE_MISSING,
                        severity="High",
                        url=form.action_url,
                        method="POST",
                        parameter=", ".join(form.field_names()[:8]),
                        description=(
                            "The form changes state over POST, has no anti-CSRF token, and the server accepted a "
                            "submission that carried only the ordinary fields. A page on another site can submit it "
                            "with the victim's session cookies."
                        ),
                        payload="",
                        evidence=(
                            f"fields: {', '.join(form.field_names()[:8])} | POST without any token returned a normal "
                            "response with no validation error"
                        ),
                        remediation=REMEDIATION,
                        confidence="high",
                    )
                )
            elif accepted is False:
                findings.append(
                    Finding(
                        check=CHECK,
                        title=TITLE_MISSING,
                        severity="Medium",
                        url=form.action_url,
                        method="POST",
                        parameter=", ".join(form.field_names()[:8]),
                        description=(
                            "The form has no anti-CSRF token field. The server rejected the token-less submission during "
                            "the probe, so another control may be in place, but nothing in the form proves it."
                        ),
                        payload="",
                        evidence=(
                            f"fields: {', '.join(form.field_names()[:8])} | token-less POST was rejected; no token field "
                            "exists in the markup"
                        ),
                        remediation=REMEDIATION,
                        confidence="medium",
                    )
                )
            else:
                findings.append(
                    Finding(
                        check=CHECK,
                        title=TITLE_MISSING,
                        severity="Medium",
                        url=form.action_url,
                        method="POST",
                        parameter=", ".join(form.field_names()[:8]),
                        description=(
                            "The form posts state without any anti-CSRF token field in its markup. The active probe was "
                            "skipped for this form, so the finding rests on the markup alone."
                        ),
                        payload="",
                        evidence=f"fields: {', '.join(form.field_names()[:8])} | no token field in the form markup",
                        remediation=REMEDIATION,
                        confidence="medium",
                    )
                )
        elif form.method == "GET":
            state_fields = [
                name for name in form.field_names() if name.lower() in STATE_PARAM_NAMES
            ]
            if state_fields:
                findings.append(
                    Finding(
                        check=CHECK,
                        title=TITLE_GET,
                        severity="Low",
                        url=form.action_url,
                        method="GET",
                        parameter=", ".join(state_fields),
                        description=(
                            "A form that names a state-changing action submits over GET, so any link or image on another "
                            "site can trigger it with the victim's session."
                        ),
                        payload="",
                        evidence=f"action fields: {', '.join(state_fields)}",
                        remediation=REMEDIATION,
                        confidence="medium",
                    )
                )
    return findings


def analyze_cookies(cookie_headers, context, https):
    findings = []
    context.count(CHECK, checks=1)
    for raw in cookie_headers:
        parts = [item.strip() for item in raw.split(";")]
        if not parts:
            continue
        name = parts[0].split("=")[0].strip()
        lowered = name.lower()
        if not any(hint in lowered for hint in SESSION_HINTS):
            continue
        flags = [item.lower() for item in parts[1:]]
        samesite = [item for item in flags if item.startswith("samesite=")]
        problems = []
        if not samesite:
            problems.append("no SameSite attribute")
        if https and "secure" not in flags:
            problems.append("no Secure attribute")
        if "httponly" not in flags:
            problems.append("no HttpOnly attribute")
        if problems:
            findings.append(
                Finding(
                    check=CHECK,
                    title=TITLE_COOKIE,
                    severity="Low",
                    url=context.target,
                    method="GET",
                    parameter=name,
                    description=(
                        "The session cookie is missing browser-side protections that limit how other sites can use it: "
                        + ", ".join(problems)
                        + "."
                    ),
                    payload="",
                    evidence=f"Set-Cookie: {raw[:180]}",
                    remediation=REMEDIATION,
                    confidence="high",
                )
            )
    return findings
