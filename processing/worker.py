import os
import sys
from pathlib import Path
import hashlib
from watchdog.events import FileSystemEvent


sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from models import queue_logs
from config import TARGETS

class MyWorker:
    """CLass to process events in system from queue"""
    EVENTS = ["created", "modified", "deleted", "moved"]

    @staticmethod
    def work_queue() -> None:
        while True:
            event_get = queue_logs.get()
            if event_get == "STOP":
                return
            print(f"🔍 Detected: {event_get}")
            mypath = MyWorker.return_path(event_get)


    @staticmethod
    def return_path(event: FileSystemEvent) -> Path | None:
        FILES = ["hosts", "passwd"]
        dir_path = Path(os.path.realpath(TARGETS[0]))
        event_src_path = Path(os.path.realpath(event.src_path))

        if event.is_directory == False:
            if (event.event_type == MyWorker.EVENTS[0] or event.event_type == MyWorker.EVENTS[1]):
                if (os.path.realpath(event.src_path) == os.path.realpath(os.path.join(TARGETS[1], FILES[0])) or
                    os.path.realpath(event.src_path) == os.path.realpath(os.path.join(TARGETS[1], FILES[1]))):
                    return event_src_path
                if event_src_path.is_relative_to(dir_path):
                    return event_src_path

            if event.event_type == MyWorker.EVENTS[3]:
                event_dest_path = Path(os.path.realpath(event.dest_path))
                if (os.path.realpath(event.dest_path) == os.path.realpath(os.path.join(TARGETS[1], FILES[0])) or
                    os.path.realpath(event.dest_path) == os.path.realpath(os.path.join(TARGETS[1], FILES[1]))):
                    return event_dest_path
                if event_dest_path.is_relative_to(dir_path):
                    return event_dest_path

        elif event.is_directory == True:
            if (event.event_type == MyWorker.EVENTS[0]):
                if event_src_path.is_relative_to(dir_path):
                    return event_src_path

            if event.event_type == MyWorker.EVENTS[3]:
                event_dest_path = Path(os.path.realpath(event.dest_path))
                if event_dest_path.is_relative_to(dir_path):
                    return event_dest_path
        return None

    @staticmethod
    def hash_file(path: Path):
        with open(path, "rb") as f:
            digest = hashlib.file_digest(f, "sha256")
        print(digest.hexdigest())

    @staticmethod
    def walk_dir():
        pass