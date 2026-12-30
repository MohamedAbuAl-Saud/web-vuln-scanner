from dataclasses import dataclass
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


@dataclass
class ScanContext:
    settings: object
    target: str
    baseline_status: int
    baseline_body: str
    baseline_elapsed: float
    time_budget: Counter

