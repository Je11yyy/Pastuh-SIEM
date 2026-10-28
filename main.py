import threading
from collectors.watch_event import MyHandler
import os
from watchdog.observers import Observer
from config import TARGETS
from models import queue_logs
from processing.work_files import MyWorker

def main() -> None:
    handler = MyHandler()
    observer = Observer()

    worker_th = threading.Thread(target=MyWorker.work_queue)
    worker_th.start()

    for path_ in TARGETS:
        path = os.path.realpath(path_)
        if path == os.path.realpath(TARGETS[1]):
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
    queue_logs.put("STOP")
    worker_th.join()

if __name__ == "__main__":
    main()