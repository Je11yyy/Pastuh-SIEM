import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config import in_scope
from models import queue_logs

from watchdog.events import FileSystemEventHandler


class MyHandler(FileSystemEventHandler):
    """Keep the callback short: filter here, do all file work in the Worker."""

    EVENTS = frozenset({"created", "modified", "deleted", "moved"})

    def on_any_event(self, event):
        if event.event_type not in MyHandler.EVENTS:
            return

        if in_scope(event.src_path):
            queue_logs.put(event)
            return

        if event.event_type == "moved" and event.dest_path is not None:
            if in_scope(event.dest_path):
                queue_logs.put(event)