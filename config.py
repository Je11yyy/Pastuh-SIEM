import socket
from pathlib import Path

TARGETS = [
    "/home/user/test",
    "/etc/passwd",
    "/etc/hosts",
]
EVENTS_FILE = Path(__file__).parent / "data" / "events.jsonl"

QUEUE_SIZE = 10_000
DEBOUNCE_SEC = 0.5
HOSTNAME = socket.gethostname()