import threading
import time

import requests


class RateLimiter:
    def __init__(self, min_interval):
        self.min_interval = max(0.0, float(min_interval))
        self._lock = threading.Lock()
        self._last = 0.0

    def wait(self):
        if self.min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            delay = self.min_interval - (now - self._last)
            if delay > 0:
                time.sleep(delay)
            self._last = time.monotonic()


class ScanSession:
    def __init__(self, settings, session=None):
        self.settings = settings
        self.session = session or requests.Session()
        self.session.headers.update(
            {
                "User-Agent": settings.user_agent,
                "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.9",
                "Connection": "close",
            }
        )
        self.session.verify = settings.verify_tls
        self.limiter = RateLimiter(settings.request_delay)

    def clone(self):
        return ScanSession(self.settings)

    def request(
        self,
        method,
        url,
        params=None,
        data=None,
        headers=None,
        allow_redirects=True,
        timeout=None,
    ):
        self.limiter.wait()
        started = time.monotonic()
        try:
            response = self.session.request(
                method=method,
                url=url,
                params=params,
                data=data,
                headers=headers,
                allow_redirects=allow_redirects,
                timeout=timeout or self.settings.request_timeout,
                stream=False,
            )
            body = self._body(response)
            elapsed = time.monotonic() - started
            return response, body, elapsed, ""
        except requests.RequestException as exc:
            elapsed = time.monotonic() - started
            return None, "", elapsed, str(exc)

    def _body(self, response):
        try:
            raw = response.content[: self.settings.max_body_bytes]
        except requests.RequestException:
            return ""
        try:
            return raw.decode(response.encoding or "utf-8", errors="replace")
        except (LookupError, UnicodeDecodeError):
            return raw.decode("utf-8", errors="replace")
