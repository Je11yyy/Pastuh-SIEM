import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

from config import LOG_POLL_INTERVAL
from models import queue_logs
from parsers import PARSERS

CHUNK_SIZE = 65_536


class LogTailer:
    """Read configured log files and push one dict per complete line."""

    def __init__(self, sources, cursor_dir, poll_interval=LOG_POLL_INTERVAL, emit=None):
        self.emit = queue_logs.put if emit is None else emit
        self.poll_interval = poll_interval
        self.cursor_dir = Path(cursor_dir)
        self.cursor_dir.mkdir(parents=True, exist_ok=True)

        self.sources = []
        for entry in sources:
            if not isinstance(entry, dict) or "kind" not in entry or "path" not in entry:
                raise ValueError('each log source needs "kind" and "path"')
            if entry["kind"] not in PARSERS:
                print(f"Unknown log source kind: {entry['kind']!r}", file=sys.stderr)
                continue
            path = str(Path(os.path.realpath(entry["path"])))
            self.sources.append(
                {"kind": entry["kind"], "path": path, "cursor": load_cursor(self.cursor_dir, path)}
            )

        self.handles = {}
        self.pending = {}
        self.saved = {}

    def run(self, stop_event):
        try:
            while not stop_event.is_set():
                self.poll_once()
                stop_event.wait(self.poll_interval)
        finally:
            for path in list(self.handles):
                self.close(path)
            self.save()

    def poll_once(self):
        for source in self.sources:
            try:
                self.read(source)
            except Exception as error:
                print(f"Cannot read {source['path']}: {error}", file=sys.stderr)
                self.close(source["path"])
        self.save()

    def read(self, source):
        path = source["path"]
        cursor = source["cursor"]

        try:
            info = os.stat(path)
        except FileNotFoundError:
            self.close(path)
            return

        if cursor["inode"] != info.st_ino or info.st_size < cursor["offset"]:
            self.reset(source, info.st_ino)

        handle = self.handles.get(path)
        if handle is None:
            handle = open(path, "rb")
            handle.seek(cursor["offset"])
            self.handles[path] = handle

        pending = self.pending.get(path, b"")
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            pending += chunk
            lines = pending.split(b"\n")
            pending = lines.pop()

            start = cursor["offset"]
            for raw in lines:
                if raw:
                    self.emit(
                        {
                            "source": source["kind"],
                            "path": path,
                            "offset": start,
                            "raw": raw.decode("utf-8", "replace").rstrip("\r"),
                        }
                    )
                start += len(raw) + 1
            cursor["offset"] = start

        self.pending[path] = pending

    def reset(self, source, inode):
        self.close(source["path"])
        source["cursor"]["inode"] = inode
        source["cursor"]["offset"] = 0

    def close(self, path):
        handle = self.handles.pop(path, None)
        if handle is not None:
            try:
                handle.close()
            except OSError:
                pass
        self.pending[path] = b""

    def save(self):
        for source in self.sources:
            cursor = source["cursor"]
            if cursor["inode"] is None:
                continue
            state = (cursor["inode"], cursor["offset"])
            if self.saved.get(source["path"]) == state:
                continue
            if save_cursor(self.cursor_dir, cursor):
                self.saved[source["path"]] = state


def cursor_file(cursor_dir, path):
    name = hashlib.sha256(path.encode("utf-8")).hexdigest()[:16] + ".json"
    return Path(cursor_dir) / name


def load_cursor(cursor_dir, path):
    try:
        with open(cursor_file(cursor_dir, path), "r", encoding="utf-8") as file:
            data = json.load(file)
    except FileNotFoundError:
        return {"path": path, "inode": None, "offset": 0}
    except (OSError, ValueError) as error:
        print(f"Ignoring broken cursor for {path}: {error}", file=sys.stderr)
        return {"path": path, "inode": None, "offset": 0}

    if data.get("path") != path or not isinstance(data.get("inode"), int):
        print(f"Ignoring cursor for another file: {path}", file=sys.stderr)
        return {"path": path, "inode": None, "offset": 0}
    if not isinstance(data.get("offset"), int) or data["offset"] < 0:
        print(f"Ignoring cursor with a bad offset: {path}", file=sys.stderr)
        return {"path": path, "inode": None, "offset": 0}
    return data


def save_cursor(cursor_dir, cursor):
    target = cursor_file(cursor_dir, cursor["path"])
    fd, tmp_name = tempfile.mkstemp(dir=cursor_dir, prefix=".cursor.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp:
            json.dump(cursor, tmp, sort_keys=True)
            tmp.write("\n")
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp_name, target)
    except OSError as error:
        print(f"Cannot save cursor for {cursor['path']}: {error}", file=sys.stderr)
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass
        return False
    return True
