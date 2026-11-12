import os
import sys
from pathlib import Path
import hashlib
from watchdog.events import FileSystemEvent
from datetime import datetime, timezone
from enum import Enum

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from models import queue_logs
from config import TARGETS, HOSTNAME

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
    """CLass to process events in system from queue"""
    EVENTS = ["created", "modified", "deleted", "moved"]
    max_size = 128000

    @staticmethod
    def work_queue(writer, base_hash: dict | None):
        last_by_path: dict[str, tuple] = {}
        def deduplication(record: dict | None):
            if record is None or record.get("status") == "UNCHANGED":
                return

            path = record.get("path")
            action = record.get("action")
            if path is None:
                writer.write_record(record)
                return

            if action == 'moved':
                signature = (action, record.get("src_path"), record.get("dest_path"), record.get("sha256"), record.get("size"), record.get("status"))
            else:
                signature = (action, record.get("sha256"), record.get("size"), record.get("status"))

            if last_by_path.get(path) == signature:
                return

            writer.write_record(record)
            last_by_path[path] = signature

        while True:
            event_get = queue_logs.get()
            if event_get == "STOP":
                return
            mypath = MyWorker.return_path(event_get)
            match mypath:
                case None:
                    if event_get.event_type == "deleted":
                        result = (Path(event_get.src_path), None, None, STATES.UNKNOWN)
                        if base_hash != None and len(base_hash) != 0:
                            if str(Path(event_get.src_path)) in base_hash:
                                result = (Path(event_get.src_path), None, None, STATES.DELETED)

                    elif event_get.event_type == "moved":
                        result = (Path(event_get.src_path), None, None, STATES.SKIPPED)
                    else:
                        continue
                    dict_log =  MyWorker.normalizer(event=event_get, result=result)
                    deduplication(dict_log)

                case _ if mypath.is_dir():
                    results = MyWorker.walk_dir(mypath, base_hash)
                    for elem in results:
                        dict_log =  MyWorker.normalizer(event=event_get, result=elem)
                        deduplication(dict_log)

                case _ if mypath.is_file():
                    try:
                        file_size = os.path.getsize(mypath)
                        if (file_size > MyWorker.max_size):
                            result = (mypath, None, file_size, STATES.TOO_LARGE)
                        else:
                            hash_ = MyWorker.hash_file(mypath)
                            result = (mypath, hash_, file_size, STATES.UNKNOWN)
                            if base_hash != None and len(base_hash) != 0:
                                if str(mypath) in base_hash:
                                    if base_hash.get(str(mypath)) != hash_:
                                        result = (mypath, hash_, file_size, STATES.CHANGED)
                                    else:
                                        result = (mypath, hash_, file_size, STATES.UNCHANGED)
                            
                        dict_log = MyWorker.normalizer(event=event_get, result=result)
                        deduplication(dict_log)

                    except OSError: #Если файла уже не существует или больше не доступен
                        result = (mypath, None, None, STATES.ERROR)
                        dict_log = MyWorker.normalizer(event=event_get, result=result)
                        deduplication(dict_log)
                case _ :
                    result = (mypath, None, None, STATES.ERROR)
                    dict_log = MyWorker.normalizer(event=event_get, result=result)
                    deduplication(dict_log)

    @staticmethod
    def normalizer(event: FileSystemEvent, result: tuple[Path | None, str | None, int | None, STATES]) -> dict | None:
        file_path, file_hash, size, state = result
        dt = datetime.now(timezone.utc)
        timestamp = dt.timestamp()

        match event.event_type:
            case "created":
                dict_log = {"timestamp": timestamp, "host": HOSTNAME, "source": "watchdog_fim", 
                            "action": event.event_type, "path": None if file_path is None else str(file_path), "src_path": event.src_path, "dest_path": None,
                            "event_is_directory":event.is_directory, "sha256": file_hash, "size": size, "status": state.value}
            case "modified":
                dict_log = {"timestamp": timestamp, "host": HOSTNAME, "source": "watchdog_fim", 
                            "action": event.event_type, "path": None if file_path is None else str(file_path), "src_path": event.src_path, "dest_path": None,
                            "event_is_directory":event.is_directory, "sha256": file_hash, "size": size, "status": state.value}
            case "deleted":
                dict_log = {"timestamp": timestamp, "host": HOSTNAME, "source": "watchdog_fim", 
                            "action": event.event_type, "path": None if file_path is None else str(file_path), "src_path": event.src_path, "dest_path": None,
                            "event_is_directory":event.is_directory, "sha256": None, "size": None, "status": state.value}
            case "moved":
                dict_log = {"timestamp": timestamp, "host": HOSTNAME, "source": "watchdog_fim", 
                            "action": event.event_type, "path": None if file_path is None else str(file_path), "src_path": event.src_path, "dest_path": event.dest_path,
                            "event_is_directory":event.is_directory, "sha256": file_hash, "size": size, "status": state.value}
            case _ :
                return None
        return dict_log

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
    def hash_file(path: Path) -> str:
        with open(path, "rb") as f:
            digest = hashlib.file_digest(f, "sha256")
        return digest.hexdigest()

    @staticmethod
    def walk_dir(path: Path, base_hash: dict | None) -> list[tuple[Path | None, str | None, int | None, STATES]]:
        result_array = []
    
        def walk_error_handler(exception: OSError):
            result_array.append((None if exception.filename is None else Path(exception.filename), None, None, STATES.ERROR))

        for dirpath, subdirs, filenames in os.walk(path, onerror=walk_error_handler):
            for file in filenames:
                file_path = Path(os.path.join(dirpath, file))
                if file_path.is_symlink():
                    result_array.append((file_path, None, None, STATES.SKIPPED))
                    continue
                try:
                    file_size = os.path.getsize(file_path)
                    if (file_size > MyWorker.max_size):
                        result_array.append((file_path, None, file_size, STATES.TOO_LARGE))
                    else:
                        file_hash = MyWorker.hash_file(file_path)
                        if base_hash != None and len(base_hash) != 0:
                            if str(file_path) in base_hash:
                                if base_hash.get(str(file_path)) != file_hash:
                                    result_array.append((file_path, file_hash, file_size, STATES.CHANGED))
                                else:
                                    result_array.append((file_path, file_hash, file_size, STATES.UNCHANGED))
                            else:
                                result_array.append((file_path, file_hash, file_size, STATES.UNKNOWN))
                        else:
                            result_array.append((file_path, file_hash, file_size, STATES.UNKNOWN))

                except OSError:
                    result_array.append((file_path, None, None, STATES.ERROR))
        return result_array