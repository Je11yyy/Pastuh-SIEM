import socket
from pathlib import Path

TARGETS = [
    "/home/user/test",
    "/etc/",
]
EVENTS_FILE = Path(__file__).parent / "data" / "events.jsonl"

QUEUE_SIZE = 10_000
HOSTNAME = socket.gethostname()