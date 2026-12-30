import re
import secrets

from ..models import Finding
from ..payloads import XSS_PAYLOADS
from .common import is_html, send, snippet

CHECK = "Cross-Site Scripting"

REFLECTED_TITLE = "Reflected cross-site scripting"
STORED_TITLE = "Stored cross-site scripting"
DOM_TITLE = "DOM cross-site scripting sink"

REMEDIATION = (
    "Encode output for the exact context it lands in (HTML body, attribute, JavaScript string, URL), use a templating "
    "engine with autoescaping, and apply a strict Content-Security-Policy."
)

DOM_SINKS = ("innerhtml", "outerhtml", "document.write", "insertadjacenthtml", "eval(", "settimeout(", "location.assign", "location.href =")
DOM_SOURCES = ("location.search", "location.hash", "location.href", "document.referrer", "window.name")

TEXT_FIELD_TYPES = ("", "text", "search", "textarea", "url", "email", "comment", "message", "name")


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
        lowered = segment.lower()
        if any(word in lowered for word in ("href=", "src=", "action=")):
            return "url"
        if '"' in segment or "'" in segment or "=" in segment:
            return "attribute"
        return "tag"
    return "html"


def _reflected(point, session, context):
    token = "wvs" + secrets.token_hex(4)
    marker = "wvsmk" + secrets.token_hex(3)
    context.count(CHECK, payloads=1)
    first, first_body, _, first_error = send(session, point, marker)
    if first is None or first_error or not is_html(first):
        return None
    index = first_body.find(marker)
    if index < 0 or _in_comment(first_body, index):
        return None
    context_name = _context(first_body, index)
    for template in XSS_PAYLOADS.get(context_name, XSS_PAYLOADS["html"]):
        payload = template.format(t=token)
        context.count(CHECK, payloads=1)
        response, body, _, error = send(session, point, payload)
        if response is None or error or not is_html(response):
            continue
        position = body.find(payload)
        if position < 0 or _in_comment(body, position):
            continue
        context.count(CHECK, payloads=1)
        confirm, confirm_body, _, confirm_error = send(session, point, payload)
        if confirm is None or confirm_error or confirm_body.find(payload) < 0:
            continue
        return Finding(
            check=CHECK,
            title=REFLECTED_TITLE,
            severity="High",
            url=point.url,
            method=point.method,
            parameter=point.param,
            description=(
                f"The parameter is reflected inside the {context_name} context without encoding. The payload below "
                "returns unescaped twice, so a victim who opens the crafted URL runs attacker JavaScript in the site origin."
            ),
            payload=payload,
            evidence=f"context: {context_name} | reflection reproduced twice | response: {snippet(body, payload)}",
            remediation=REMEDIATION,
            confidence="high",
        )
    return None


def run(point, session, context):
    context.count(CHECK, checks=1)
    finding = _reflected(point, session, context)
    return [finding] if finding else []


def scan_stored(forms, session, context):
    findings = []
    for form in forms:
        token = "wvss" + secrets.token_hex(4)
        payload = f"<svg/onload=alert('{token}')>"
        if form.method != "POST":
            continue
        data = form.default_data()
        editable = [
            name for name, value in data.items()
            if name.lower() not in {"submit", "button", "image", "reset", "file"}
        ]
        if not editable:
            continue
        context.count(CHECK, checks=1, payloads=1)
        body_data = {name: payload for name in editable}
        response, _, _, error = session.request("POST", form.action_url, data=body_data)
        if response is None or error:
            continue
        pages = [form.page_url] + list(context.pages[:6])
        for page in pages:
            context.count(CHECK, payloads=1)
            page_response, page_body, _, page_error = session.request("GET", page)
            if page_response is None or page_error or payload not in page_body:
                continue
            if not is_html(page_response):
                continue
            context.count(CHECK, payloads=1)
            again, again_body, _, again_error = session.request("GET", page)
            if again is None or again_error or payload not in again_body:
                continue
            findings.append(
                Finding(
                    check=CHECK,
                    title=STORED_TITLE,
                    severity="High",
                    url=page,
                    method="POST",
                    parameter=", ".join(editable),
                    description=(
                        "A payload submitted through the form is stored by the application and returned unencoded on "
                        "the page afterwards. Every visitor of that page runs the attacker script."
                    ),
                    payload=payload,
                    evidence=f"submitted to {form.action_url} | payload found unencoded on {page} twice | response: {snippet(page_body, token)}",
                    remediation=REMEDIATION,
                    confidence="high",
                )
            )
            break
    return findings


def scan_dom(session, pages, context):
    findings = []
    for page in pages[:8]:
        context.count(CHECK, checks=1, payloads=1)
        response, body, _, error = session.request("GET", page)
        if response is None or error or not is_html(response):
            continue
        lowered = body.lower()
        sink = next((name for name in DOM_SINKS if name in lowered), "")
        source = next((name for name in DOM_SOURCES if name in lowered), "")
        if not sink or not source:
            continue
        context.count(CHECK, payloads=1)
        confirm, confirm_body, _, confirm_error = session.request("GET", page)
        if confirm is None or confirm_error or sink not in confirm_body.lower() or source not in confirm_body.lower():
            continue
        findings.append(
            Finding(
                check=CHECK,
                title=DOM_TITLE,
                severity="Low",
                url=page,
                method="GET",
                parameter=source,
                description=(
                    f"Page script writes a client controlled source ({source}) into a DOM sink ({sink}). Review the "
                    "flow: if the value reaches the sink without sanitising, the page is open to DOM based XSS."
                ),
                payload="",
                evidence=f"source: {source} | sink: {sink} | both present on two fetches",
                remediation=REMEDIATION,
                confidence="medium",
            )
        )
    return findings
