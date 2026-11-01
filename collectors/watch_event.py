from watchdog.events import FileSystemEventHandler, FileSystemEvent
import sys
from pathlib import Path
import os

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config import TARGETS
from models import queue_logs

class MyHandler(FileSystemEventHandler):
    """CLass to get logs by events in system"""
    EVENTS = ["created", "modified", "deleted", "moved"]

    @staticmethod
    def check_dir(event) -> bool:
        if event.is_directory:
            return True
        return False

    @staticmethod
    def filter_files(event: FileSystemEvent) -> bool:
        files = ["hosts", "passwd"]
        dir_path = Path(os.path.realpath(TARGETS[0]))
        event_src_path = Path(os.path.realpath(event.src_path))

        if event.event_type in MyHandler.EVENTS:
            if (os.path.realpath(event.src_path) == os.path.realpath(os.path.join(TARGETS[1], files[0])) or
                os.path.realpath(event.src_path) == os.path.realpath(os.path.join(TARGETS[1], files[1]))):
                return True
            if event_src_path.is_relative_to(dir_path):
                return True

            if event.event_type == MyHandler.EVENTS[3]:
                event_dest_path = Path(os.path.realpath(event.dest_path))
                if (os.path.realpath(event.dest_path) == os.path.realpath(os.path.join(TARGETS[1], files[0])) or
                    os.path.realpath(event.dest_path) == os.path.realpath(os.path.join(TARGETS[1], files[1]))):
                    return True
                if event_dest_path.is_relative_to(dir_path):
                    return True
        return False

    @staticmethod
    def filter_dir(event: FileSystemEvent) -> bool:
        dir_path = Path(os.path.realpath(TARGETS[0]))
        event_src_path = Path(os.path.realpath(event.src_path))
        src_inside = event_src_path.is_relative_to(dir_path)

        if event.event_type == "created":
            return src_inside

        if event.event_type == "deleted":
            return src_inside

        if event.event_type == "moved":
            event_dest_path = Path(os.path.realpath(event.dest_path))
            dest_inside = event_dest_path.is_relative_to(dir_path)
            return src_inside or dest_inside
        return False

    def on_any_event(self, event: FileSystemEvent) -> None:
        if MyHandler.check_dir(event):
            if MyHandler.filter_dir(event):
                queue_logs.put(event)
        else:
            if MyHandler.filter_files(event):
                queue_logs.put(event)