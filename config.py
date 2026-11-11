import socket
from pathlib import Path

TARGETS = [
    "/home/user/test",
    "/etc"
]
EVENTS_FILE = Path(__file__).parent / "SIEM_logs" / "events.jsonl"
BASE_FILE = Path(__file__).parent / "storage" / "baseline.json"

QUEUE_SIZE = 10_000
HOSTNAME = socket.gethostname()
BackupCount = 5
MAX_BYTES = 1048576