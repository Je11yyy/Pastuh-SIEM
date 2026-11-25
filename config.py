import json
import os
import socket
from pathlib import Path

BASE_DIR = Path(__file__).parent


def _env(name, default):
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        return json.loads(raw)
    except json.JSONDecodeError as error:
        raise ValueError(f"{name}: {error}") from error


TARGETS = _env(
    "SIEM_TARGETS",
    [
        {"path": "/home/user/test", "recursive": True},
        {"path": "/etc", "recursive": False, "files": ["hosts", "passwd"]},
    ],
)

_state = os.environ.get("SIEM_STATE_DIR")
if _state:
    EVENTS_FILE = Path(_state) / "events.jsonl"
    BASE_FILE = Path(_state) / "baseline.json"
    CURSOR_DIR = Path(_state) / "cursors"
else:
    EVENTS_FILE = BASE_DIR / "SIEM_logs" / "events.jsonl"
    BASE_FILE = BASE_DIR / "storage" / "baseline.json"
    CURSOR_DIR = BASE_DIR / "storage" / "cursors"

BACKUP_DIR = Path(os.environ.get("SIEM_BACKUP_DIR", BASE_DIR / "backups"))
STAGING_DIR = Path(os.environ.get("SIEM_STAGING_DIR", BASE_DIR / "restore-staging"))
WATCH_ROOT = Path(os.environ.get("SIEM_WATCH_ROOT", "/watch"))
SNAPSHOT_MAX_SIZE = 1_048_576
MAX_SNAPSHOTS = 20

LOG_SOURCES = _env("SIEM_LOG_SOURCES", [])
LOG_POLL_INTERVAL = float(os.environ.get("SIEM_LOG_POLL_INTERVAL", "1.0"))
SSH_TIMEZONE = os.environ.get("SIEM_SSH_TIMEZONE")

HTTP_FAIL_THRESHOLD = int(os.environ.get("SIEM_HTTP_FAIL_THRESHOLD", "5"))
HTTP_FAIL_WINDOW = float(os.environ.get("SIEM_HTTP_FAIL_WINDOW", "60"))

SSH_FAIL_THRESHOLD = int(os.environ.get("SIEM_SSH_FAIL_THRESHOLD", "5"))
SSH_FAIL_WINDOW = float(os.environ.get("SIEM_SSH_FAIL_WINDOW", "60"))
APACHE_ALERT_STATUSES = _env("SIEM_APACHE_ALERT_STATUSES", [401, 500, 502, 503])

QUEUE_SIZE = 10_000
HOSTNAME = socket.gethostname()

BackupCount = 5
MAX_BYTES = 1048576
MAX_SIZE = 128000
DEDUP_CACHE_SIZE = 50_000


def canonical(path):
    """Absolute path with symlinks resolved."""
    return Path(os.path.realpath(os.fspath(path)))


def in_scope(path):
    """True when this path is something we must process."""
    target = canonical(path)
    for root in TARGETS:
        base = canonical(root["path"])
        names = root.get("files") or ()
        if names:
            if target in [base / name for name in names]:
                return True
            continue
        if root.get("recursive"):
            if target.is_relative_to(base):
                return True
        elif target.parent == base:
            return True
    return False


def observer_targets():
    """(path, recursive) pairs for Watchdog."""
    return [
        (str(canonical(root["path"])), bool(root.get("recursive")))
        for root in TARGETS
    ]
