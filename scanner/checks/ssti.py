from ..models import Finding
from .common import send, snippet

CHECK = "Server-Side Template Injection"

REMEDIATION = (
    "Do not build templates from user input. Pass user values as template variables, and if templates must be "
    "user supplied, render them in a sandbox with the dangerous filters and objects removed."
)

PAYLOADS = [
    ("{{7*7}}", "49", "Jinja2 or Twig"),
    ("${7*7}", "49", "Freemarker or Spring EL"),
    ("#{7*7}", "49", "Ruby or Thymeleaf"),
    ("<%= 7*7 %>", "49", "ERB or EJS"),
    ("{{7*'7'}}", "7777777", "Jinja2 or Twig"),
    ("${{7*7}}", "49", "Handlebars or Thymeleaf"),
    ("*{7*7}", "49", "Thymeleaf"),
    ("@(7*7)", "49", "Razor"),
]


def run(point, session, context):
    context.count(CHECK, checks=1)
    baseline = context.baseline_body or ""
    for payload, result, engine in PAYLOADS:
        context.count(CHECK, payloads=1)
        response, body, _, error = send(session, point, payload)
        if response is None or error:
            continue
        if payload in body or result not in body or result in baseline:
            continue
        context.count(CHECK, payloads=1)
        confirm, confirm_body, _, confirm_error = send(session, point, payload)
        if confirm is None or confirm_error:
            continue
        if payload in confirm_body or result not in confirm_body:
            continue
        return [
            Finding(
                check=CHECK,
                title="Server-side template injection",
                severity="High",
                url=point.url,
                method=point.method,
                parameter=point.param,
                description=(
                    f"The parameter is rendered as part of a template. The arithmetic expression below is evaluated "
                    f"by the {engine} engine and the result appears in the response, twice, instead of the literal text."
                ),
                payload=payload,
                evidence=f"expression evaluated to {result} twice | response: {snippet(body, result)}",
                remediation=REMEDIATION,
                confidence="high",
            )
        ]
    return []
