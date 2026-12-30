import secrets

from ..models import Finding
from ..payloads import XSS_PAYLOADS

CHECK = "Cross-Site Scripting"
TITLE = "Reflected cross-site scripting"

REMEDIATION = (
    "Encode output for the exact context it lands in (HTML body, attribute, JavaScript string), use a templating "
    "engine with autoescaping, and apply a strict Content-Security-Policy."
)


def _send(session, point, value):
    params = dict(point.params)
    params[point.param] = value
    if point.method == "POST":
        return session.request("POST", point.url, data=params)
    return session.request("GET", point.url, params=params)


def _is_html(response):
    return "html" in (response.headers.get("Content-Type", "") or "").lower()


def _in_comment(body, index):
    opening = body.rfind("<!--", 0, index)
    if opening < 0:
        return False
    closing = body.find("-->", opening)
    return closing == -1 or closing > index


def _context(body, index):
    before = body[:index]
    script_open = before.rfind("<script")
    script_close = before.rfind("</script")
    if script_open > script_close:
        return "script"
    tag_open = before.rfind("<")
    tag_close = before.rfind(">")
    if tag_open > tag_close:
        segment = before[tag_open:]
        if '"' in segment or "'" in segment or "=" in segment:
            return "attribute"
        return "tag"
    return "html"


def _snippet(body, needle, width=220):
    index = body.find(needle)
    if index < 0:
        return ""
    start = max(0, index - width // 2)
    return body[start:start + width].replace("\n", " ").strip()


def run(point, session, context):
    findings = []
    token = "wvs" + secrets.token_hex(4)
    marker = "wvsmk" + secrets.token_hex(3)
    first, first_body, _, first_error = _send(session, point, marker)
    if first is None or first_error or not _is_html(first):
        return findings
    index = first_body.find(marker)
    if index < 0:
        return findings
    if _in_comment(first_body, index):
        return findings
    context_name = _context(first_body, index)
    for template in XSS_PAYLOADS.get(context_name, XSS_PAYLOADS["html"]):
        payload = template.format(t=token)
        response, body, _, error = _send(session, point, payload)
        if response is None or error or not _is_html(response):
            continue
        position = body.find(payload)
        if position < 0:
            continue
        if _in_comment(body, position):
            continue
        confirm, confirm_body, _, confirm_error = _send(session, point, payload)
        if confirm is None or confirm_error or confirm_body.find(payload) < 0:
            continue
        findings.append(
            Finding(
                check=CHECK,
                title=TITLE,
                severity="High",
                url=point.url,
                method=point.method,
                parameter=point.param,
                description=(
                    f"The parameter is reflected inside the {context_name} context without encoding. The payload below "
                    "returns unescaped in the response, so a victim who opens the crafted URL runs attacker JavaScript "
                    "in the site origin."
                ),
                payload=payload,
                evidence=(
                    f"context: {context_name} | reflection reproduced twice | "
                    f"response: {_snippet(body, payload)}"
                ),
                remediation=REMEDIATION,
                confidence="high",
            )
        )
        break
    return findings
