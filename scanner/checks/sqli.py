import difflib
import re

from ..models import Finding
from ..payloads import BOOLEAN_PAIRS, ERROR_PAYLOADS, SQL_ERROR_SIGNATURES, TIME_PAYLOADS

CHECK = "SQL Injection"
TITLE_ERROR = "Error-based SQL injection"
TITLE_BOOLEAN = "Boolean-based blind SQL injection"
TITLE_TIME = "Time-based blind SQL injection"

REMEDIATION = (
    "Use parameterized queries or prepared statements for every database call, validate and cast input types, "
    "and disable detailed database error output in production."
)


def _send(session, point, value, allow_redirects=True):
    params = dict(point.params)
    params[point.param] = value
    if point.method == "POST":
        return session.request("POST", point.url, data=params, allow_redirects=allow_redirects)
    return session.request("GET", point.url, params=params, allow_redirects=allow_redirects)


def _signature(body):
    for dbms, pattern in SQL_ERROR_SIGNATURES:
        match = re.search(pattern, body, re.IGNORECASE)
        if match:
            return dbms, match.group(0)
    return "", ""


def _snippet(body, needle, width=200):
    index = body.find(needle)
    if index < 0:
        return body[:width].replace("\n", " ").strip()
    start = max(0, index - width // 2)
    return body[start:start + width].replace("\n", " ").strip()


def _stable_error(session, point, baseline, context):
    for payload in ERROR_PAYLOADS:
        context.count(CHECK, payloads=1)
        response, body, _, error = _send(session, point, payload)
        if response is None or error:
            continue
        dbms, matched = _signature(body)
        if not dbms or matched in baseline:
            continue
        context.count(CHECK, payloads=1)
        second, second_body, _, _ = _send(session, point, payload)
        if second is None:
            continue
        second_dbms, _ = _signature(second_body)
        if second_dbms != dbms:
            continue
        return Finding(
            check=CHECK,
            title=TITLE_ERROR,
            severity="High",
            url=point.url,
            method=point.method,
            parameter=point.param,
            description=(
                f"The parameter reflects a {dbms} database error when a quote character is injected, "
                "which means user input reaches the SQL query without proper parameterization."
            ),
            payload=payload,
            evidence=f"database: {dbms} | matched: {matched} | response: {_snippet(body, matched)}",
            remediation=REMEDIATION,
            confidence="high" if dbms != "Generic" else "medium",
        )
    return None


def _shape(response, body):
    return response.status_code, len(body), body


def _normalize(body):
    return re.sub(r"\s+", " ", body or "").strip()[:20000]


def _similarity(first, second):
    left = _normalize(first)
    right = _normalize(second)
    if not left and not right:
        return 1.0
    return difflib.SequenceMatcher(None, left, right).ratio()


def _boolean(session, point, baseline, context):
    for true_payload, false_payload in BOOLEAN_PAIRS:
        context.count(CHECK, payloads=2)
        first_true = _send(session, point, true_payload)
        first_false = _send(session, point, false_payload)
        if first_true[0] is None or first_false[0] is None:
            continue
        true_status, true_length, true_body = _shape(first_true[0], first_true[1])
        false_status, false_length, false_body = _shape(first_false[0], first_false[1])
        if true_status == false_status:
            separation = _similarity(true_body, false_body)
            if separation > 0.98:
                continue
        else:
            separation = 0.0
        baseline_true = _similarity(baseline, true_body)
        baseline_false = _similarity(baseline, false_body)
        if baseline_true <= baseline_false:
            continue
        context.count(CHECK, payloads=2)
        second_true = _send(session, point, true_payload)
        second_false = _send(session, point, false_payload)
        if second_true[0] is None or second_false[0] is None:
            continue
        if second_true[0].status_code != true_status or second_false[0].status_code != false_status:
            continue
        second_separation = _similarity(second_true[1], second_false[1])
        if abs(second_separation - separation) > 0.02:
            continue
        evidence = (
            f"true condition: status {true_status}, {true_length} bytes | "
            f"false condition: status {false_status}, {false_length} bytes | "
            f"response similarity {separation:.3f} reproduced at {second_separation:.3f} | "
            f"baseline similarity {baseline_true:.3f} to true and {baseline_false:.3f} to false"
        )
        return Finding(
            check=CHECK,
            title=TITLE_BOOLEAN,
            severity="High",
            url=point.url,
            method=point.method,
            parameter=point.param,
            description=(
                "Two conditions that differ only in truth value produce consistently different pages, and the "
                "original request matches the true branch. The parameter controls the SQL query result."
            ),
            payload=f"{true_payload}  ||  {false_payload}",
            evidence=evidence,
            remediation=REMEDIATION,
            confidence="high",
        )
    return None


def _time_based(session, point, context):
    sleep_seconds = context.settings.sqli_sleep
    baseline_elapsed = max(0.05, context.baseline_elapsed)
    for dbms, payload_template, control_template in TIME_PAYLOADS:
        if not context.time_budget.take():
            return None
        payload = payload_template.format(s=sleep_seconds)
        context.count(CHECK, payloads=1)
        response, body, elapsed, error = _send(session, point, payload)
        if response is None or error:
            continue
        if elapsed < baseline_elapsed + sleep_seconds * 0.75:
            continue
        if not context.time_budget.take():
            return None
        control = control_template.format(s=sleep_seconds)
        context.count(CHECK, payloads=1)
        control_response, control_body, control_elapsed, control_error = _send(session, point, control)
        if control_response is None or control_error:
            continue
        if control_elapsed > baseline_elapsed + sleep_seconds * 0.6:
            continue
        context.count(CHECK, payloads=1)
        second, second_body, second_elapsed, second_error = _send(session, point, payload)
        if second is None or second_error:
            continue
        if second_elapsed < baseline_elapsed + sleep_seconds * 0.75:
            continue
        evidence = (
            f"database: {dbms} | baseline {baseline_elapsed:.2f}s | injected {elapsed:.2f}s and {second_elapsed:.2f}s "
            f"| sleep(0) control {control_elapsed:.2f}s"
        )
        return Finding(
            check=CHECK,
            title=TITLE_TIME,
            severity="High",
            url=point.url,
            method=point.method,
            parameter=point.param,
            description=(
                "A time delay payload that asks the database to pause makes the response arrive later, twice in a row, "
                "while the same payload with a zero delay does not. The database executes the injected statement."
            ),
            payload=payload,
            evidence=evidence,
            remediation=REMEDIATION,
            confidence="high",
        )
    return None


def run(point, session, context):
    findings = []
    context.count(CHECK, checks=1)
    baseline = context.baseline_body
    error_finding = _stable_error(session, point, baseline, context)
    if error_finding:
        return [error_finding]
    boolean_finding = _boolean(session, point, baseline, context)
    if boolean_finding:
        return [boolean_finding]
    if context.settings.time_based_enabled:
        time_finding = _time_based(session, point, context)
        if time_finding:
            return [time_finding]
    return findings
