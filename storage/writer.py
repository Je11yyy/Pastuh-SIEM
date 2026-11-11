import json
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

class JsonlWriter():
    """CLass to write logs into jsonl file"""
    def __init__(self, path: Path, max_bytes: int, count_backups: int) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)

        self.logger = logging.getLogger('siem.jsonl')
        self.logger.setLevel(logging.INFO)
        self.logger.propagate = False

        handler = RotatingFileHandler(path, maxBytes=max_bytes, backupCount=count_backups, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(message)s"))
        self.logger.addHandler(handler)

    def write_record(self, record: dict | None):
        if record is None:
            return None

        line = json.dumps(record, ensure_ascii=False)
        self.logger.info(line)