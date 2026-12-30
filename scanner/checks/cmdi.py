import html as html_module
import secrets
import time

from ..models import Finding
from .common import send, snippet

CHECK = "OS Command Injection"

REMEDIATION = (
    "Never pass user input to a shell. Use an API that takes an argument vector, allowlist the accepted values, "
    "and run the service with the least privileges it needs."
)

OUTPUT_PAYLOADS = [
    ";echo {m}",
    "|echo {m}",
    "&& echo {m}",
    "|| echo {m}",
    "`echo {m}`",
    "$(echo {m})",
    "%0aecho {m}",
    ";printf {m}",
]

TIME_PAYLOADS = [
    (";sleep {s}", ";sleep 0"),
    ("|sleep {s}", "|sleep 0"),
    ("&& sleep {s}", "&& sleep 0"),
    ("$(sleep {s})", "$(sleep 0)"),
    ("`sleep {s}`", "`sleep 0`"),
]


def _output_based(session, point, context):
    token = "wvscmd" + secrets.token_hex(4)
    for template in OUTPUT_PAYLOADS:
        payload = template.format(m=token)
        context.count(CHECK, payloads=1)
        response, body, _, error = send(session, point, payload)
        if response is None or error:
            continue
        if token not in html_module.unescape(body).replace(payload, "") or token in (context.baseline_body or ""):
            continue
        context.count(CHECK, payloads=1)
        confirm, confirm_body, _, confirm_error = send(session, point, payload)
        if confirm is None or confirm_error or token not in html_module.unescape(confirm_body).replace(payload, ""):
            continue
        if confirm.status_code != response.status_code:
            continue
        return Finding(
            check=CHECK,
            title="OS command injection",
            severity="Critical",
            url=point.url,
            method=point.method,
            parameter=point.param,
            description=(
                "The parameter is passed to a shell. A command appended to the value runs on the server and its "
                "output comes back in the response, twice in a row."
            ),
            payload=payload,
            evidence=f"command output marker returned twice | response: {snippet(body, token)}",
            remediation=REMEDIATION,
            confidence="high",
        )
    return None


def _time_based(session, point, context):
    seconds = max(3, int(context.settings.sqli_sleep))
    baseline = max(0.05, context.baseline_elapsed)
    for template, control_template in TIME_PAYLOADS:
        if not context.time_budget.take():
            return None
        payload = template.format(s=seconds)
        context.count(CHECK, payloads=1)
        response, body, elapsed, error = send(session, point, payload)
        if response is None or error or elapsed < baseline + seconds * 0.7:
            continue
        if not context.time_budget.take():
            return None
        control = control_template.format(s=seconds)
        context.count(CHECK, payloads=1)
        control_response, _, control_elapsed, control_error = send(session, point, control)
        if control_response is None or control_error:
            continue
        if control_elapsed > baseline + seconds * 0.5:
            continue
        context.count(CHECK, payloads=1)
        second, _, second_elapsed, second_error = send(session, point, payload)
        if second is None or second_error or second_elapsed < baseline + seconds * 0.7:
            continue
        return Finding(
            check=CHECK,
            title="Blind OS command injection (time based)",
            severity="Critical",
            url=point.url,
            method=point.method,
            parameter=point.param,
            description=(
                "A shell sleep appended to the parameter delays the response twice, while the same command with a "
                "zero delay answers immediately. The value reaches a shell even though nothing is echoed back."
            ),
            payload=payload,
            evidence=(
                f"baseline {baseline:.2f}s | delayed {elapsed:.2f}s and {second_elapsed:.2f}s | "
                f"zero delay control {control_elapsed:.2f}s"
            ),
            remediation=REMEDIATION,
            confidence="high",
        )
    return None


def run(point, session, context):
    context.count(CHECK, checks=1)
    finding = _output_based(session, point, context)
    if finding:
        return [finding]
    if context.settings.time_based_enabled:
        finding = _time_based(session, point, context)
        if finding:
            return [finding]
    return []
