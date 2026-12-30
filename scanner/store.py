import threading
import time


class ScanStore:
    def __init__(self, ttl_seconds):
        self.ttl = ttl_seconds
        self._lock = threading.Lock()
        self._items = {}

    def save(self, result):
        with self._lock:
            self._items[result.scan_id] = (time.monotonic(), result)
            self._prune()

    def get(self, scan_id):
        with self._lock:
            entry = self._items.get(scan_id)
            return entry[1] if entry else None

    def _prune(self):
        now = time.monotonic()
        expired = [key for key, (saved, _) in self._items.items() if now - saved > self.ttl]
        for key in expired:
            self._items.pop(key, None)
