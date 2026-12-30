import os
from dataclasses import dataclass
from functools import lru_cache

from dotenv import load_dotenv

load_dotenv()


def _int(name, default):
    try:
        return int(os.getenv(name, default))
    except (TypeError, ValueError):
        return int(default)


def _float(name, default):
    try:
        return float(os.getenv(name, default))
    except (TypeError, ValueError):
        return float(default)


def _bool(name, default):
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    secret_key: str
    host: str
    port: int
    debug: bool
    user_agent: str
    request_timeout: int
    request_delay: float
    max_workers: int
    crawl_depth: int
    max_pages: int
    max_points: int
    max_time_based: int
    time_based_enabled: bool
    sqli_sleep: int
    csrf_active_probe: bool
    max_scan_seconds: int
    result_ttl: int
    verify_tls: bool
    max_body_bytes: int


@lru_cache(maxsize=1)
def get_settings():
    return Settings(
        secret_key=os.getenv("SECRET_KEY", "change-me-in-env"),
        host=os.getenv("HOST", "127.0.0.1"),
        port=_int("PORT", 5000),
        debug=_bool("FLASK_DEBUG", False),
        user_agent=os.getenv("USER_AGENT", "WebVulnScanner/1.0"),
        request_timeout=_int("REQUEST_TIMEOUT", 12),
        request_delay=_float("REQUEST_DELAY", 0.15),
        max_workers=_int("MAX_WORKERS", 6),
        crawl_depth=_int("CRAWL_DEPTH", 2),
        max_pages=_int("MAX_PAGES", 25),
        max_points=_int("MAX_INJECTION_POINTS", 40),
        max_time_based=_int("MAX_TIME_BASED_TESTS", 14),
        time_based_enabled=_bool("TIME_BASED_ENABLED", True),
        sqli_sleep=_int("SQLI_SLEEP_SECONDS", 5),
        csrf_active_probe=_bool("CSRF_ACTIVE_PROBE", True),
        max_scan_seconds=_int("MAX_SCAN_SECONDS", 420),
        result_ttl=_int("RESULT_TTL_SECONDS", 3600),
        verify_tls=_bool("VERIFY_TLS", False),
        max_body_bytes=_int("MAX_BODY_BYTES", 800000),
    )
