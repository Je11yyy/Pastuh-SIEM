import hashlib
import os
import stat
import sys
import time
from collections import OrderedDict
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from watchdog.events import FileSystemEvent

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config import DEDUP_CACHE_SIZE, HOSTNAME, MAX_SIZE, canonical, in_scope
from models import STOP, queue_logs
from parsers import parse
from storage.reader import baseline_key


class STATES(Enum):
    SUCCESS = 'SUCCESS'
    TOO_LARGE = 'TOO_LARGE'
    DELETED = 'DELETED'
    ERROR = 'ERROR'
    SKIPPED = 'SKIPPED'
    UNKNOWN = 'UNKNOWN'
    UNCHANGED = 'UNCHANGED'
    CHANGED = 'CHANGED'


class MyWorker:
    """Worker that processes file and log events taken from the queue."""

    EVENTS = ["created", "modified", "deleted", "moved"]

    @staticmethod
    def work_queue(writer, base_hash, rules=None):
        last_by_path = OrderedDict()

        def deduplication(dict_log):
            if dict_log is None or dict_log.get("status") == "UNCHANGED":
                return

            path = dict_log.get("path")
            if path is None:
                writer.write_record(dict_log)
                return

            action = dict_log.get("action")
            if action == 'moved':
                signature = (action, dict_log.get("src_path"), dict_log.get("dest_path"),
                             dict_log.get("sha256"), dict_log.get("size"), dict_log.get("status"))
            else:
                signature = (action, dict_log.get("sha256"), dict_log.get("size"),
                             dict_log.get("status"))

            if last_by_path.get(path) == signature:
                return

            writer.write_record(dict_log)
            last_by_path[path] = signature
            last_by_path.move_to_end(path)
            while len(last_by_path) > DEDUP_CACHE_SIZE:
                last_by_path.popitem(last=False)

        while True:
            event_get = queue_logs.get()
            if event_get is STOP:
                return
            try:
                match event_get:
                    case dict():
                        MyWorker.process_log(event_get, writer, rules)
                    case _:
                        MyWorker.process_event(event_get, base_hash, deduplication)
            except Exception as error:  
                print(f"Worker failed on {event_get!r}: {error}", file=sys.stderr)
                if isinstance(event_get, dict):
                    MyWorker.record_log_failure(event_get, writer)
                else:
                    MyWorker.record_failure(event_get, deduplication)

    @staticmethod
    def process_event(event, base_hash, deduplication):
        skipped = MyWorker.symlink_path(event)
        if skipped is not None:
            deduplication(MyWorker.normalizer(event, (skipped, None, None, STATES.SKIPPED)))
            return

        mypath = MyWorker.return_path(event)
        match mypath:
            case None:
                results = MyWorker.out_of_scope_results(event, base_hash)
            case _ if mypath.is_dir():
                results = MyWorker.walk_dir(mypath, base_hash)
            case _:
                results = [MyWorker.file_result(mypath, base_hash)]

        for result in results:
            deduplication(MyWorker.normalizer(event, result))

    @staticmethod
    def symlink_path(event):
        """Symlink this event is about, or None. Symlinks are never followed."""
        candidate = event.dest_path if event.event_type == "moved" else event.src_path
        if candidate is None or not Path(candidate).is_symlink():
            return None
        return Path(candidate)

    @staticmethod
    def return_path(event: FileSystemEvent) -> Path | None:
        if event.event_type == "created":
            return canonical(event.src_path) if in_scope(event.src_path) else None

        if event.event_type == "modified":
            if event.is_directory:
                return None
            return canonical(event.src_path) if in_scope(event.src_path) else None

        if event.event_type == "moved" and event.dest_path is not None:
            return canonical(event.dest_path) if in_scope(event.dest_path) else None

        return None

    @staticmethod
    def out_of_scope_results(event, base_hash):
        """Records for events that carry no readable file: deletes and moves out."""
        if event.event_type == "deleted":
            path_key = baseline_key(event.src_path)
            path = Path(path_key)
            if event.is_directory:
                return [(path, None, None, STATES.SKIPPED)]
            if base_hash and path_key in base_hash:
                return [(path, None, None, STATES.DELETED)]
            return [(path, None, None, STATES.UNKNOWN)]

        if event.event_type == "moved":
            return [(Path(baseline_key(event.src_path)), None, None, STATES.SKIPPED)]

        return []

    @staticmethod
    def file_result(mypath, base_hash):
        info = mypath.stat()
        if not stat.S_ISREG(info.st_mode):
            return (mypath, None, None, STATES.SKIPPED)
        if info.st_size > MAX_SIZE:
            return (mypath, None, info.st_size, STATES.TOO_LARGE)
        file_hash = MyWorker.hash_file(mypath)
        return (mypath, file_hash, info.st_size, MyWorker.baseline_state(mypath, file_hash, base_hash))

    @staticmethod
    def baseline_state(mypath, file_hash, base_hash):
        path_key = baseline_key(mypath)
        if base_hash and path_key in base_hash:
            if base_hash.get(path_key) != file_hash:
                return STATES.CHANGED
            return STATES.UNCHANGED
        return STATES.UNKNOWN

    @staticmethod
    def normalizer(event: FileSystemEvent, result) -> dict | None:
        file_path, file_hash, size, state = result
        timestamp = datetime.now(timezone.utc).timestamp()
        path = None if file_path is None else str(file_path)

        match event.event_type:
            case "created" | "modified":
                return {"timestamp": timestamp, "host": HOSTNAME, "source": "watchdog_fim",
                        "action": event.event_type, "path": path, "src_path": event.src_path,
                        "dest_path": None, "event_is_directory": event.is_directory,
                        "sha256": file_hash, "size": size, "status": state.value}
            case "deleted":
                return {"timestamp": timestamp, "host": HOSTNAME, "source": "watchdog_fim",
                        "action": event.event_type, "path": path, "src_path": event.src_path,
                        "dest_path": None, "event_is_directory": event.is_directory,
                        "sha256": None, "size": None, "status": state.value}
            case "moved":
                return {"timestamp": timestamp, "host": HOSTNAME, "source": "watchdog_fim",
                        "action": event.event_type, "path": path, "src_path": event.src_path,
                        "dest_path": event.dest_path, "event_is_directory": event.is_directory,
                        "sha256": file_hash, "size": size, "status": state.value}
        return None

    @staticmethod
    def record_failure(event, deduplication):
        """Best-effort ERROR record for an event that could not be processed."""
        try:
            path = Path(baseline_key(event.src_path))
            if event.event_type not in MyWorker.EVENTS:
                return
            deduplication(MyWorker.normalizer(event, (path, None, None, STATES.ERROR)))
        except Exception as error:
            print(f"Worker could not record a failure for {event!r}: {error}", file=sys.stderr)

    @staticmethod
    def process_log(line, writer, rules=None):
        """Parse and store one line, then run the rules. Logs skip FIM dedup."""
        dict_log = MyWorker.log_normalizer(line)
        writer.write_record(dict_log)
        if rules is not None:
            for alert in rules.observe(dict_log):
                writer.write_record(alert)

    @staticmethod
    def log_normalizer(line):
        """Normalize a log line; `status` is the parse outcome, not the HTTP code."""
        timestamp = time.time()
        parsed = parse(line["source"], line["raw"])
        dict_log = {"timestamp": timestamp, "ingested_at": timestamp, "host": HOSTNAME,
                    "source": line["source"], "action": "unparsed", "path": line["path"],
                    "offset": line["offset"], "status": "unparsed", "raw": line["raw"]}
        if parsed is None:
            return dict_log

        event_time = parsed.pop("event_time", None)
        dict_log.update(parsed)
        dict_log["status"] = "ok"
        if event_time is not None:
            dict_log["timestamp"] = event_time
        return dict_log

    @staticmethod
    def record_log_failure(line, writer):
        """Best-effort ERROR record for a log line that could not be stored."""
        try:
            writer.write_record({"timestamp": time.time(), "host": HOSTNAME,
                                 "source": line["source"], "action": "unparsed",
                                 "path": line["path"], "offset": line["offset"],
                                 "status": "ERROR", "raw": line["raw"]})
        except Exception as error:
            print(f"Worker could not record a log failure: {error}", file=sys.stderr)

    @staticmethod
    def hash_file(path: Path) -> str:
        with open(path, "rb") as f:
            digest = hashlib.file_digest(f, "sha256")
        return digest.hexdigest()

    @staticmethod
    def walk_dir(path: Path, base_hash):
        result_array = []

        def walk_error_handler(exception: OSError):
            filename = None if exception.filename is None else Path(exception.filename)
            result_array.append((filename, None, None, STATES.ERROR))

        for dirpath, subdirs, filenames in os.walk(path, onerror=walk_error_handler):
            kept = []
            for name in subdirs:
                sub_path = Path(dirpath, name)
                if sub_path.is_symlink():
                    result_array.append((sub_path, None, None, STATES.SKIPPED))
                else:
                    kept.append(name)
            subdirs[:] = kept

            for name in filenames:
                file_path = Path(dirpath, name)
                try:
                    if file_path.is_symlink():
                        result_array.append((file_path, None, None, STATES.SKIPPED))
                        continue
                    result_array.append(MyWorker.file_result(file_path, base_hash))
                except OSError:
                    result_array.append((file_path, None, None, STATES.ERROR))

        return result_array
