import os
import sys
from pathlib import Path
import hashlib
from watchdog.events import FileSystemEvent
from enum import Enum, auto

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from models import queue_logs
from config import TARGETS, HOSTNAME

class STATES(Enum):
    SUCCESS = auto()
    TOO_LARGE = auto()
    DELETED = auto()
    ERROR = auto()
    SKIPPED = auto()

class MyWorker:
    """CLass to process events in system from queue"""
    EVENTS = ["created", "modified", "deleted", "moved"]
    max_size = 128000

    @staticmethod
    def work_queue():
        while True:
            event_get = queue_logs.get()
            if event_get == "STOP":
                return
            mypath = MyWorker.return_path(event_get)
            match mypath:
                case None:
                    if event_get.event_type == "deleted":
                        result = [(Path(event_get.src_path), None, STATES.DELETED)]
                    else:
                        print(f"No file path to hash: {event_get}")

                case _ if mypath.is_dir():
                    result = MyWorker.walk_dir(mypath)

                case _ if mypath.is_file():
                    try:
                        file_size = os.path.getsize(mypath)
                        if (file_size > MyWorker.max_size):
                            result = [(mypath, None, STATES.TOO_LARGE)]
                        else:
                            hash_ = MyWorker.hash_file(mypath)
                            result = (mypath, hash_, STATES.SUCCESS)
                            MyWorker.normalizer(event=event_get, result=result)
                    except OSError: #Если файла уже не существует или больше не доступен
                        result = [(mypath, None, STATES.ERROR)]
                case _ :
                    result = [(mypath, None, STATES.ERROR)]

    @staticmethod
    def normalizer(event: FileSystemEvent,  result: tuple[Path | None, str | None, STATES]):
        file_path, file_hash, state = result

        if event.event_type == MyWorker.EVENTS[0]:
            dict_log = {"host": HOSTNAME, "source": "watchdog_fim", "action": event.event_type, "src_path": file_path, 
                        "hash": file_hash, "status": state}
            
            for key, value in dict_log.items():
                print(f'{key}: {value}')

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
    def walk_dir(path: Path) -> list[tuple[Path | None, str | None, STATES]]:
        result_array = []
    
        def walk_error_handler(exception: OSError):
            result_array.append((None if exception.filename is None else Path(exception.filename), None, STATES.ERROR))

        for dirpath, subdirs, filenames in os.walk(path, onerror=walk_error_handler):
            for file in filenames:
                file_path = Path(os.path.join(dirpath, file))

                try:
                    file_size = os.path.getsize(file_path)
                    if (file_size > MyWorker.max_size):
                        result_array.append((file_path, None, STATES.TOO_LARGE))
                    else:
                        file_hash = MyWorker.hash_file(file_path)
                        result_array.append((file_path, file_hash, STATES.SUCCESS))
                except OSError:
                    result_array.append((file_path, None, STATES.ERROR))
        return result_array