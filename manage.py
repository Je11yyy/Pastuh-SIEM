import argparse
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from config import (
    BACKUP_DIR,
    BASE_FILE,
    MAX_SIZE,
    MAX_SNAPSHOTS,
    SNAPSHOT_MAX_SIZE,
    STAGING_DIR,
    WATCH_ROOT,
    in_scope,
)
from storage.reader import BaselineReader, baseline_key
from storage.versions import VersionStore


def load_entries(baseline_path):
    existing = BaselineReader(baseline_path).read_file()
    return {} if existing is None else dict(existing)


def save_entries(baseline_path, entries):
    """Replace the file in one step so a crash cannot tear it."""
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=baseline_path.parent, prefix=".baseline.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp:
            json.dump(entries, tmp, indent=4, sort_keys=True)
            tmp.write("\n")
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp_name, baseline_path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass
        raise


def enroll_file(baseline_path, file_path, max_size):
    if file_path.is_symlink():
        raise ValueError(f"Refusing to enroll a symlink: {file_path}")
    if not file_path.exists():
        raise ValueError(f"File does not exist: {file_path}")
    if not file_path.is_file():
        raise ValueError(f"Not a regular file: {file_path}")

    size = file_path.stat().st_size
    if size > max_size:
        raise ValueError(f"File is {size} bytes, over the {max_size} byte limit: {file_path}")

    entries = load_entries(baseline_path)
    with open(file_path, "rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()

    path_key = baseline_key(file_path)
    created = path_key not in entries
    entries[path_key] = digest
    save_entries(baseline_path, entries)
    return {"path_key": path_key, "sha256": digest, "created": created}


def remove_entry(baseline_path, file_path):
    entries = load_entries(baseline_path)

    candidates = [baseline_key(file_path), str(Path(os.path.abspath(file_path)))]
    path_key = next((key for key in candidates if key in entries), None)
    if path_key is None:
        raise ValueError(f"Not in the baseline: {file_path}")

    del entries[path_key]
    save_entries(baseline_path, entries)
    return {"path_key": path_key, "remaining": len(entries)}


def main(argv=None):
    parser = argparse.ArgumentParser(prog="manage.py", description="Manage Pastuh FIM data.")
    parser.add_argument("-b", "--baseline", type=Path, default=Path(BASE_FILE))
    commands = parser.add_subparsers(dest="command", required=True)

    enroll = commands.add_parser("enroll", help="add or update one file")
    enroll.add_argument("path", type=Path)

    remove = commands.add_parser("remove", help="drop one entry, keep the file")
    remove.add_argument("path", type=Path)

    commands.add_parser("show", help="list trusted files")
    
    snapshot = commands.add_parser("snapshot", help="save one file version")
    snapshot.add_argument("path", type=Path)

    versions = commands.add_parser("versions", help="list saved file versions")
    versions.add_argument("path", nargs="?", type=Path)

    restore = commands.add_parser("restore", help="restore a version into staging")
    restore.add_argument("version_id")

    delete_version = commands.add_parser("delete-version", help="delete one saved version")
    delete_version.add_argument("version_id")

    args = parser.parse_args(argv)

    try:
        if args.command == "enroll":
            result = enroll_file(args.baseline, args.path, MAX_SIZE)
            action = "added" if result["created"] else "updated"
            print(f"{action}: {result['path_key']}")
            print(f"sha256: {result['sha256']}")
            return 0

        if args.command == "remove":
            result = remove_entry(args.baseline, args.path)
            print(f"removed: {result['path_key']}")
            print(f"entries left: {result['remaining']}")
            return 0

        if args.command == "show":
            entries = list(load_entries(args.baseline).items())
            print(f"entries: {len(entries)}")
            for path_key, digest in entries:
                print(f"{digest}  {path_key}")
            return 0

        store = VersionStore(
            BACKUP_DIR,
            STAGING_DIR,
            WATCH_ROOT,
            max_size=SNAPSHOT_MAX_SIZE,
            max_versions=MAX_SNAPSHOTS,
            scope_check=in_scope,
        )
        if args.command == "snapshot":
            result = store.snapshot(args.path)
            print(f"snapshot: {result['id']}")
            print(f"path: {result['path']}")
            print(f"size: {result['size']}")
            print(f"sha256: {result['sha256']}")
            return 0

        if args.command == "versions":
            entries = store.list_versions(args.path)
            print(f"versions: {len(entries)}")
            for entry in entries:
                print(
                    f"{entry['id']}  {entry['created_at']}  {entry['size']} bytes  "
                    f"{entry['sha256']}  /watch/{entry['path']}"
                )
            return 0

        if args.command == "delete-version":
            result = store.delete_version(args.version_id)
            print(f"deleted snapshot: {result['id']}")
            return 0

        result = store.restore(args.version_id)
        print(f"restored: {result['id']}")
        print(f"path: {result['path']}")
        print(f"size: {result['size']}")
        print(f"sha256: {result['sha256']}")
        return 0
    except (OSError, ValueError) as error:
        print(f"{args.command} failed: {error}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
