import os
import signal
import threading
from pathlib import Path
from watchdog.observers import Observer
from collectors.log_tail import LogTailer
from collectors.watch_event import MyHandler
from config import (
    APACHE_ALERT_STATUSES,
    BackupCount,
    BASE_FILE,
    CURSOR_DIR,
    EVENTS_FILE,
    LOG_POLL_INTERVAL,
    LOG_SOURCES,
    MAX_BYTES,
    SSH_FAIL_THRESHOLD,
    SSH_FAIL_WINDOW,
    observer_targets,
)
from models import STOP, queue_logs
from processing.rules import Rules
from processing.work_files import MyWorker
from storage.reader import BaselineReader
from storage.writer import JsonlWriter


def _stop(signum, frame):
    raise KeyboardInterrupt


def main() -> None:
    baseline_reader = BaselineReader(Path(os.path.realpath(BASE_FILE)))
    try:
        base_hash = baseline_reader.read_file()
    except (OSError, ValueError) as error:
        print(f"Cannot load baseline: {error}")
        return

    try:
        writer = JsonlWriter(
            path=Path(os.path.realpath(EVENTS_FILE)),
            max_bytes=MAX_BYTES,
            count_backups=BackupCount,
        )
    except OSError as error:
        print(f"Cannot open the event journal: {error}")
        return

    try:
        rules = Rules(
            ssh_threshold=SSH_FAIL_THRESHOLD,
            ssh_window=SSH_FAIL_WINDOW,
            apache_statuses=APACHE_ALERT_STATUSES,
        )
        tailer = LogTailer(
            sources=LOG_SOURCES,
            cursor_dir=CURSOR_DIR,
            poll_interval=LOG_POLL_INTERVAL,
        )
    except (OSError, ValueError) as error:
        print(f"Cannot configure log sources: {error}")
        return

    handler = MyHandler()
    observer = Observer()
    for mypath, recursive in observer_targets():
        observer.schedule(handler, path=mypath, recursive=recursive)

    worker_th = threading.Thread(
        target=MyWorker.work_queue,
        args=(writer, base_hash, rules),
        name="fim-worker",
    )
    stop_tailer = threading.Event()
    tailer_th = threading.Thread(
        target=tailer.run,
        args=(stop_tailer,),
        name="log-tailer",
        daemon=True,
    )

    worker_th.start()
    observer.start()
    if tailer.sources:
        tailer_th.start()
        for source in tailer.sources:
            print(f"tailing {source['kind']} log: {source['path']}")
    signal.signal(signal.SIGTERM, _stop)

    try:
        while observer.is_alive():
            observer.join(1)
    except KeyboardInterrupt:
        observer.stop()
        print("Watchdog stopped!")

    observer.join()
    stop_tailer.set()
    if tailer_th.is_alive():
        tailer_th.join()
    queue_logs.put(STOP)
    worker_th.join()


if __name__ == "__main__":
    main()
