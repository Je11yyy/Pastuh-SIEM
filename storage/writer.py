import json
import logging
from logging.handlers import RotatingFileHandler

LOGGER_NAME = "siem.jsonl"


class JsonlWriter:
    """Append one JSON object per line to a rotating journal."""

    def __init__(self, path, max_bytes, count_backups):
        path.parent.mkdir(parents=True, exist_ok=True)

        self.logger = logging.getLogger(LOGGER_NAME)
        self.logger.setLevel(logging.INFO)
        self.logger.propagate = False

        for handler in list(self.logger.handlers):
            self.logger.removeHandler(handler)
            handler.close()

        handler = RotatingFileHandler(
            path, maxBytes=max_bytes, backupCount=count_backups, encoding="utf-8"
        )
        handler.setFormatter(logging.Formatter("%(message)s"))
        self.logger.addHandler(handler)

    def write_record(self, record):
        if record is None:
            return
        self.logger.info(json.dumps(record, ensure_ascii=False))
