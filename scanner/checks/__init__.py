from dataclasses import dataclass, field
import threading


class Counter:
    def __init__(self, limit):
        self.limit = limit
        self.used = 0
        self._lock = threading.Lock()

    def take(self):
        with self._lock:
            if self.used >= self.limit:
                return False
            self.used += 1
            return True


class Stats:
    def __init__(self):
        self._lock = threading.Lock()
        self._items = {}

    def add(self, check, checks=0, payloads=0):
        with self._lock:
            entry = self._items.setdefault(check, {"checks": 0, "payloads": 0, "findings": 0})
            entry["checks"] += checks
            entry["payloads"] += payloads

    def finding(self, check, count=1):
        with self._lock:
            entry = self._items.setdefault(check, {"checks": 0, "payloads": 0, "findings": 0})
            entry["findings"] += count

    def snapshot(self):
        with self._lock:
            return {name: dict(values) for name, values in self._items.items()}


@dataclass
class ScanContext:
    settings: object
    target: str
    baseline_status: int
    baseline_body: str
    baseline_elapsed: float
    time_budget: Counter
    stats: Stats = field(default_factory=Stats)
    pages: list = field(default_factory=list)

    def count(self, check, checks=0, payloads=0):
        self.stats.add(check, checks=checks, payloads=payloads)

    def finding(self, check, count=1):
        self.stats.finding(check, count)
