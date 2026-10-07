import hashlib
import logging
import os
import queue
import threading

log = logging.getLogger("siem.worker")


def sha256_of(path: str, max_bytes: int = 100 * 1024 * 1024) -> str | None:
    try:
        if os.path.getsize(path) > max_bytes:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


class Worker(threading.Thread):
    def __init__(self, q: queue.Queue, store, host: str):
        super().__init__(name="worker", daemon=True)
        self.q = q
        self.store = store
        self.host = host

    def normalize(self, raw) -> dict:
        target = raw.dest or raw.path
        event = {
            "timestamp": raw.ts,
            "host": self.host,
            "source": "fim",
            "action": raw.action,
            "path": raw.path,
            "dest": raw.dest or None,
            "sha256": None,
            "size": None,
            "uid": None,
            "mode": None,
        }
        if raw.action != "deleted":
            event["sha256"] = sha256_of(target)
            try:
                st = os.stat(target)
                event["size"] = st.st_size
                event["uid"] = st.st_uid
                event["mode"] = oct(st.st_mode & 0o777)
            except OSError:
                pass
        return event

    def run(self) -> None:
        while True:
            raw = self.q.get()
            if raw is None:
                self.q.task_done()
                break
            try:
                self.store.write(self.normalize(raw))
            except Exception:
                log.exception("ошибка обработки %s", raw)
            finally:
                self.q.task_done()