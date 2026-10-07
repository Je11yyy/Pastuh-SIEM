from watchdog.events import FileSystemEventHandler, FileSystemEvent
import sys
from pathlib import Path
from watchdog.observers import Observer
import os

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config import TARGETS
from models import queue_logs

class MyHandler(FileSystemEventHandler):
    """CLass to get logs by events in system"""
    EVENTS = ["created", "modified", "deleted", "moved"]

    @staticmethod
    def check(event) -> bool:
        return not event.is_directory

    @staticmethod
    def filter_files(event: FileSystemEvent) -> bool:
        files = ["hosts", "passwd"]
        if (event.src_path == os.path.realpath(TARGETS[1]+files[0]) or
            event.src_path == os.path.realpath(TARGETS[1]+files[1])):
            return True
        return False


    def on_any_event(self, event: FileSystemEvent) -> None:
        if MyHandler.check(event):
            print(f"🔍 Detected file: {event}")
            if MyHandler.filter_files(event):
                queue_logs.put(event)


handler = MyHandler()
observer = Observer()

for path_ in TARGETS:
    path = os.path.realpath(path_)
    if os.path.isfile(path):
        observer.schedule(handler, path=path, recursive=False)
    else:
        observer.schedule(handler, path=path, recursive=True)
observer.start()

try:
    while observer.is_alive():
        observer.join(1)
except KeyboardInterrupt:
    observer.stop()
    print("🔴  Watchdog stopped!")
observer.join()