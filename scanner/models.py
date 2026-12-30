from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]


@dataclass
class Finding:
    check: str
    title: str
    severity: str
    url: str
    method: str
    parameter: str
    description: str
    payload: str
    evidence: str
    remediation: str
    confidence: str = "high"

    def to_dict(self):
        return {
            "check": self.check,
            "title": self.title,
            "severity": self.severity,
            "url": self.url,
            "method": self.method,
            "parameter": self.parameter,
            "description": self.description,
            "payload": self.payload,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "confidence": self.confidence,
        }


@dataclass
class InjectionPoint:
    url: str
    method: str
    param: str
    params: dict
    kind: str
    page_url: str = ""

    def label(self):
        return f"{self.method} {self.url} [{self.param}]"


@dataclass
class FormInfo:
    page_url: str
    action_url: str
    method: str
    fields: list = field(default_factory=list)
    token_field: str = ""
    risky: bool = False

    def field_names(self):
        return [item["name"] for item in self.fields if item.get("name")]

    def default_data(self):
        data = {}
        for item in self.fields:
            name = item.get("name")
            if not name:
                continue
            if item.get("type") in {"submit", "button", "image", "reset", "file"}:
                continue
            data[name] = item.get("value", "")
        return data


@dataclass
class PassiveInfo:
    server: str = ""
    powered_by: str = ""
    technologies: list = field(default_factory=list)
    missing_headers: list = field(default_factory=list)
    present_headers: list = field(default_factory=list)
    cookies: list = field(default_factory=list)

    def to_dict(self):
        return {
            "server": self.server,
            "powered_by": self.powered_by,
            "technologies": self.technologies,
            "missing_headers": self.missing_headers,
            "present_headers": self.present_headers,
            "cookies": self.cookies,
        }


@dataclass
class CrawlResult:
    pages: list = field(default_factory=list)
    forms: list = field(default_factory=list)
    links: list = field(default_factory=list)


@dataclass
class ScanResult:
    scan_id: str
    target: str
    final_url: str
    started_at: str
    finished_at: str = ""
    duration_seconds: float = 0.0
    status: str = "running"
    phase: str = "queued"
    progress: int = 0
    pages_crawled: int = 0
    forms_found: int = 0
    points_tested: int = 0
    error: str = ""
    findings: list = field(default_factory=list)
    passive: PassiveInfo = field(default_factory=PassiveInfo)
    options: dict = field(default_factory=dict)
    checks_run: list = field(default_factory=list)
    stats: dict = field(default_factory=dict)

    def counts(self):
        result = {name: 0 for name in SEVERITY_ORDER}
        for finding in self.findings:
            result[finding.severity] = result.get(finding.severity, 0) + 1
        return result

    def sorted_findings(self):
        return sorted(
            self.findings,
            key=lambda item: (SEVERITY_ORDER.index(item.severity), item.check, item.url),
        )

    def to_dict(self):
        return {
            "scan_id": self.scan_id,
            "target": self.target,
            "final_url": self.final_url,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": round(self.duration_seconds, 2),
            "status": self.status,
            "error": self.error,
            "options": self.options,
            "checks_run": self.checks_run,
            "stats": self.stats,
            "summary": {
                "total": len(self.findings),
                "by_severity": self.counts(),
                "pages_crawled": self.pages_crawled,
                "forms_found": self.forms_found,
                "points_tested": self.points_tested,
            },
            "passive": self.passive.to_dict(),
            "findings": [item.to_dict() for item in self.sorted_findings()],
        }
