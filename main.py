import threading
from collectors.watch_event import MyHandler
import os
from pathlib import Path 
from watchdog.observers import Observer
from config import TARGETS, BackupCount, MAX_BYTES, EVENTS_FILE, BASE_FILE
from models import queue_logs
from processing.work_files import MyWorker
from storage.writer import JsonlWriter
from storage.reader import BaselineReader

def main() -> None:
    baseline_reader = BaselineReader(Path(os.path.realpath(BASE_FILE)))
    base_hash = baseline_reader.read_file()

    if base_hash is None:
        print("Baseline file doesn't exist; files will be UNKNOWN")
    elif not base_hash:
        print("Baseline is empty; files will be UNKNOWN")

    writer = JsonlWriter(
        path=Path(os.path.realpath(EVENTS_FILE)),
        max_bytes=MAX_BYTES,
        count_backups=BackupCount,
    )

    handler = MyHandler()
    observer = Observer()

    for path_ in TARGETS:
        path = os.path.realpath(path_)
        if path == os.path.realpath(TARGETS[1]):
            observer.schedule(handler, path=path, recursive=False)
        else:
            observer.schedule(handler, path=path, recursive=True)

    worker_th = threading.Thread(
        target=MyWorker.work_queue,
        args=(writer, base_hash),
    )
    worker_th.start()
    observer.start()

    try:
        while observer.is_alive():
            observer.join(1)
    except KeyboardInterrupt:
        observer.stop()
        print("🔴  Watchdog stopped!")
    observer.join()
    queue_logs.put("STOP")
    worker_th.join()

if __name__ == "__main__":
    main()