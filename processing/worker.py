import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from models import queue_logs

class MyWorker:
    """CLass to process events in system from queue"""
    @staticmethod
    def work_queue() -> None:
        while True:
            event_get = queue_logs.get()
            if event_get == "STOP":
                return
            print(f"🔍 Detected: {event_get}")