import fcntl
import functools
import hashlib
import json
import os
import re
import stat
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

MANIFEST_NAME = "manifest.json"
OBJECTS_NAME = "objects"
SCHEMA_VERSION = 1
MAX_MANIFEST_BYTES = 65_536
MAX_SOURCE_PATH_CHARS = 2_048
ID_PATTERN = re.compile(r"[0-9a-f]{32}")
DIGEST_PATTERN = re.compile(r"[0-9a-f]{64}")


def serialized_store_operation(method):
    @functools.wraps(method)
    def locked(self, *args, **kwargs):
        self._ensure_backup_dirs()
        lock_path = self.backup_dir / ".versions.lock"
        descriptor = os.open(
            lock_path,
            os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise ValueError("Version-store lock must be a regular file")
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            try:
                return method(self, *args, **kwargs)
            finally:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)

    return locked


class VersionStore:
    """Create bounded immutable snapshots and restore them into staging."""

    def __init__(
        self,
        backup_dir,
        staging_dir,
        watch_root,
        max_size=1_048_576,
        max_versions=20,
        scope_check=None,
    ):
        self.watch_root = Path(watch_root).resolve(strict=True)
        if not self.watch_root.is_dir():
            raise ValueError(f"Watch root is not a directory: {self.watch_root}")

        self.backup_dir = Path(backup_dir).resolve()
        self.staging_dir = Path(staging_dir).resolve()
        self.objects_dir = self.backup_dir / OBJECTS_NAME
        self.manifest_path = self.backup_dir / MANIFEST_NAME
        self.max_size = max_size
        self.max_versions = max_versions
        self.scope_check = scope_check or self._inside_watch

        if self.max_size < 0:
            raise ValueError("Snapshot size limit must not be negative")
        if self.max_versions < 1:
            raise ValueError("Snapshot count limit must be at least one")
        self._validate_storage_roots()

    def _inside_watch(self, path):
        try:
            Path(path).resolve().relative_to(self.watch_root)
            return True
        except ValueError:
            return False

    def _validate_storage_roots(self):
        watch = self.watch_root
        backup = self.backup_dir
        staging = self.staging_dir

        for name, path in (("backup", backup), ("staging", staging)):
            if path == watch or path.is_relative_to(watch) or watch.is_relative_to(path):
                raise ValueError(f"{name} storage must be separate from the watch root")
        if (
            backup == staging
            or backup.is_relative_to(staging)
            or staging.is_relative_to(backup)
        ):
            raise ValueError("Backup and staging directories must be separate")

    def _source_relative(self, source_path, require_file):
        candidate = Path(source_path)
        if not candidate.is_absolute():
            candidate = Path.cwd() / candidate
        candidate = Path(os.path.abspath(os.fspath(candidate)))
        if candidate.is_symlink():
            raise ValueError(f"Symlinks are not allowed as snapshot sources: {candidate}")
        try:
            source = candidate.resolve(strict=require_file)
        except FileNotFoundError as error:
            raise ValueError(f"Source file does not exist: {candidate}") from error

        try:
            relative = source.relative_to(self.watch_root)
        except ValueError as error:
            raise ValueError(f"Source must be inside {self.watch_root}: {source}") from error
        if not relative.parts or any(part in ("", ".", "..") for part in relative.parts):
            raise ValueError(f"Invalid source path: {source}")

        if not self.scope_check(source):
            raise ValueError(f"Source is not in the configured FIM scope: {source}")

        if require_file:
            try:
                info = source.lstat()
            except FileNotFoundError as error:
                raise ValueError(f"Source file does not exist: {source}") from error
            if not stat.S_ISREG(info.st_mode):
                raise ValueError(f"Source must be a regular file: {source}")
            if info.st_size > self.max_size:
                raise ValueError(
                    f"Source is {info.st_size} bytes; limit is {self.max_size}: {source}"
                )

        return source, PurePosixPath(*relative.parts).as_posix()

    def _read_manifest(self):
        if self.manifest_path.is_symlink():
            raise ValueError("Manifest must not be a symlink")
        try:
            size = self.manifest_path.stat().st_size
        except FileNotFoundError:
            return {"schema_version": SCHEMA_VERSION, "snapshots": []}

        if not stat.S_ISREG(self.manifest_path.stat().st_mode):
            raise ValueError("Manifest must be a regular file")
        if size > MAX_MANIFEST_BYTES:
            raise ValueError("Manifest exceeds the maximum supported size")

        try:
            with self.manifest_path.open("r", encoding="utf-8") as file:
                manifest = json.load(file)
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise ValueError(f"Cannot read snapshot manifest: {error}") from error

        if not isinstance(manifest, dict) or set(manifest) != {"schema_version", "snapshots"}:
            raise ValueError("Invalid snapshot manifest structure")
        if type(manifest["schema_version"]) is not int or manifest["schema_version"] != SCHEMA_VERSION:
            raise ValueError("Unsupported snapshot manifest version")
        snapshots = manifest["snapshots"]
        if not isinstance(snapshots, list) or len(snapshots) > self.max_versions:
            raise ValueError("Invalid snapshot list or snapshot limit exceeded")

        seen = set()
        for item in snapshots:
            self._validate_entry(item)
            if item["id"] in seen:
                raise ValueError(f"Duplicate snapshot ID: {item['id']}")
            seen.add(item["id"])
        return manifest

    def _validate_entry(self, item):
        fields = {"id", "path", "created_at", "size", "sha256"}
        if not isinstance(item, dict) or set(item) != fields:
            raise ValueError("Invalid snapshot entry")
        if not isinstance(item["id"], str) or ID_PATTERN.fullmatch(item["id"]) is None:
            raise ValueError("Invalid snapshot ID")

        relative = item["path"]
        if (
            not isinstance(relative, str)
            or not relative
            or len(relative) > MAX_SOURCE_PATH_CHARS
            or "\\" in relative
        ):
            raise ValueError("Invalid snapshot source path")
        parsed = PurePosixPath(relative)
        if (
            parsed.is_absolute()
            or parsed.as_posix() != relative
            or any(part in ("", ".", "..") for part in parsed.parts)
        ):
            raise ValueError("Snapshot source path must be a normalized relative path")

        size = item["size"]
        if isinstance(size, bool) or not isinstance(size, int) or not 0 <= size <= self.max_size:
            raise ValueError("Invalid snapshot size")
        if not isinstance(item["sha256"], str) or DIGEST_PATTERN.fullmatch(item["sha256"]) is None:
            raise ValueError("Invalid snapshot SHA-256")
        if not isinstance(item["created_at"], str):
            raise ValueError("Invalid snapshot timestamp")
        try:
            timestamp = datetime.fromisoformat(item["created_at"])
        except ValueError as error:
            raise ValueError("Invalid snapshot timestamp") from error
        if timestamp.tzinfo is None:
            raise ValueError("Snapshot timestamp must include a timezone")

    def _ensure_backup_dirs(self):
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        if self.backup_dir.is_symlink() or not self.backup_dir.is_dir():
            raise ValueError("Backup path must be a real directory")
        self.objects_dir.mkdir(exist_ok=True)
        if self.objects_dir.is_symlink() or not self.objects_dir.is_dir():
            raise ValueError("Snapshot object path must be a real directory")

    def _validate_object_inventory(self, manifest):
        expected = {
            f"{item['id']}.bin": item["size"] for item in manifest["snapshots"]
        }
        found = set()
        for path in self.objects_dir.iterdir():
            if path.name.startswith(".snapshot.") and path.name.endswith(".tmp"):
                raise ValueError("An incomplete snapshot temp file needs manual inspection")
            if path.name not in expected:
                raise ValueError(f"Unindexed snapshot content needs manual inspection: {path.name}")
            if path.is_symlink() or not path.is_file() or path.stat().st_size != expected[path.name]:
                raise ValueError(f"Invalid snapshot content file: {path.name}")
            found.add(path.name)
        missing = set(expected) - found
        if missing:
            raise ValueError(f"Snapshot content is missing: {sorted(missing)[0]}")

    @staticmethod
    def _fsync_directory(path):
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        try:
            descriptor = os.open(path, flags)
        except OSError:
            return
        try:
            os.fsync(descriptor)
        except OSError:
            pass
        try:
            os.close(descriptor)
        except OSError:
            pass

    def _save_manifest(self, manifest):
        descriptor, temporary = tempfile.mkstemp(
            dir=self.backup_dir, prefix=".manifest.", suffix=".tmp"
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as file:
                json.dump(manifest, file, indent=2, sort_keys=True)
                file.write("\n")
                file.flush()
                os.fsync(file.fileno())
            os.replace(temporary, self.manifest_path)
            self._fsync_directory(self.backup_dir)
        except BaseException:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
            raise

    @staticmethod
    def _stat_signature(info):
        return (
            info.st_dev,
            info.st_ino,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )

    @serialized_store_operation
    def snapshot(self, source_path):
        source, relative = self._source_relative(source_path, require_file=True)
        self._ensure_backup_dirs()
        manifest = self._read_manifest()
        self._validate_object_inventory(manifest)
        if len(manifest["snapshots"]) >= self.max_versions:
            raise ValueError(
                f"Snapshot limit reached ({self.max_versions}); remove a version explicitly first"
            )

        identifier = uuid.uuid4().hex
        object_path = self.objects_dir / f"{identifier}.bin"
        temporary = None
        installed = False
        try:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(source, flags)
            with os.fdopen(descriptor, "rb") as source_file:
                before = os.fstat(source_file.fileno())
                if not stat.S_ISREG(before.st_mode):
                    raise ValueError(f"Source is not a regular file: {source}")
                if before.st_size > self.max_size:
                    raise ValueError(
                        f"Source is {before.st_size} bytes; limit is {self.max_size}: {source}"
                    )

                fd, temporary = tempfile.mkstemp(
                    dir=self.objects_dir, prefix=".snapshot.", suffix=".tmp"
                )
                digest = hashlib.sha256()
                total = 0
                with os.fdopen(fd, "wb") as output:
                    while True:
                        chunk = source_file.read(65_536)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > self.max_size:
                            raise ValueError(
                                f"Source grew beyond the {self.max_size} byte snapshot limit"
                            )
                        digest.update(chunk)
                        output.write(chunk)
                    output.flush()
                    os.fsync(output.fileno())

                after = os.fstat(source_file.fileno())
                try:
                    current_path_info = source.lstat()
                except FileNotFoundError as error:
                    raise ValueError("Source path changed while the snapshot was being created") from error
                if (
                    self._stat_signature(before) != self._stat_signature(after)
                    or self._stat_signature(after) != self._stat_signature(current_path_info)
                ):
                    raise ValueError("Source changed while the snapshot was being created")

            os.link(temporary, object_path)
            installed = True
            os.unlink(temporary)
            temporary = None
            entry = {
                "id": identifier,
                "path": relative,
                "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "size": total,
                "sha256": digest.hexdigest(),
            }
            manifest["snapshots"].append(entry)
            self._save_manifest(manifest)
            self._fsync_directory(self.objects_dir)
            return dict(entry)
        except BaseException:
            if temporary is not None:
                try:
                    os.unlink(temporary)
                except FileNotFoundError:
                    pass
            if installed:
                try:
                    object_path.unlink()
                except FileNotFoundError:
                    pass
            raise

    def list_versions(self, source_path=None):
        manifest = self._read_manifest()
        relative = None
        if source_path is not None:
            _, relative = self._source_relative(source_path, require_file=False)
        entries = [
            dict(item)
            for item in manifest["snapshots"]
            if relative is None or item["path"] == relative
        ]
        return list(reversed(entries))

    @serialized_store_operation
    def delete_version(self, identifier):
        if not isinstance(identifier, str) or ID_PATTERN.fullmatch(identifier) is None:
            raise ValueError("Invalid snapshot ID")
        manifest = self._read_manifest()
        entry = next(
            (item for item in manifest["snapshots"] if item["id"] == identifier),
            None,
        )
        if entry is None:
            raise ValueError(f"Snapshot not found: {identifier}")

        object_path = self.objects_dir / f"{identifier}.bin"
        if object_path.is_symlink():
            raise ValueError("Snapshot object must not be a symlink")
        updated = {
            "schema_version": SCHEMA_VERSION,
            "snapshots": [
                item for item in manifest["snapshots"] if item["id"] != identifier
            ],
        }
        self._save_manifest(updated)
        try:
            object_path.unlink()
        except FileNotFoundError:
            pass
        except OSError as error:
            raise ValueError(
                f"Snapshot record was removed but its content could not be deleted: {error}"
            ) from error
        self._fsync_directory(self.objects_dir)
        return dict(entry)

    def _safe_staging_target(self, relative_path):
        relative = PurePosixPath(relative_path)
        if (
            relative.is_absolute()
            or not relative.parts
            or any(part in ("", ".", "..") for part in relative.parts)
        ):
            raise ValueError("Unsafe restore path in snapshot manifest")

        self.staging_dir.mkdir(parents=True, exist_ok=True)
        if self.staging_dir.is_symlink() or not self.staging_dir.is_dir():
            raise ValueError("Staging path must be a real directory")

        current = self.staging_dir
        for part in relative.parts[:-1]:
            current = current / part
            if current.is_symlink():
                raise ValueError("Symlink found in staging destination path")
            current.mkdir(exist_ok=True)
            if current.is_symlink() or not current.is_dir():
                raise ValueError("Staging destination parent is not a directory")

        target = current / relative.parts[-1]
        if target.is_symlink() or target.exists():
            raise ValueError(f"Staging destination already exists: {target}")
        if not target.parent.resolve().is_relative_to(self.staging_dir.resolve()):
            raise ValueError("Restore destination escapes the staging directory")
        return target

    @serialized_store_operation
    def restore(self, identifier):
        if not isinstance(identifier, str) or ID_PATTERN.fullmatch(identifier) is None:
            raise ValueError("Invalid snapshot ID")
        manifest = self._read_manifest()
        entry = next(
            (item for item in manifest["snapshots"] if item["id"] == identifier),
            None,
        )
        if entry is None:
            raise ValueError(f"Snapshot not found: {identifier}")

        if self.objects_dir.is_symlink() or not self.objects_dir.is_dir():
            raise ValueError("Snapshot object directory is missing or unsafe")
        object_path = self.objects_dir / f"{identifier}.bin"
        if object_path.is_symlink():
            raise ValueError("Snapshot object must not be a symlink")
        try:
            object_info = object_path.stat()
        except FileNotFoundError as error:
            raise ValueError("Snapshot content is missing") from error
        if not stat.S_ISREG(object_info.st_mode) or object_info.st_size != entry["size"]:
            raise ValueError("Snapshot content size or file type does not match the manifest")

        target = self._safe_staging_target(entry["path"])
        fd, temporary = tempfile.mkstemp(
            dir=target.parent, prefix=".restore.", suffix=".tmp"
        )
        try:
            digest = hashlib.sha256()
            total = 0
            with os.fdopen(fd, "wb") as output:
                source_descriptor = os.open(
                    object_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                )
                with os.fdopen(source_descriptor, "rb") as source:
                    opened_info = os.fstat(source.fileno())
                    if (
                        not stat.S_ISREG(opened_info.st_mode)
                        or self._stat_signature(opened_info) != self._stat_signature(object_info)
                    ):
                        raise ValueError("Snapshot content changed before restore")
                    while True:
                        chunk = source.read(65_536)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > self.max_size:
                            raise ValueError("Snapshot content exceeds the configured size limit")
                        digest.update(chunk)
                        output.write(chunk)
                    final_info = os.fstat(source.fileno())
                    if self._stat_signature(opened_info) != self._stat_signature(final_info):
                        raise ValueError("Snapshot content changed during restore")
                output.flush()
                os.fsync(output.fileno())

            if total != entry["size"] or digest.hexdigest() != entry["sha256"]:
                raise ValueError("Snapshot SHA-256 verification failed")
            try:
                os.link(temporary, target)
            except FileExistsError as error:
                raise ValueError(f"Staging destination already exists: {target}") from error
            self._fsync_directory(target.parent)
            return {
                "id": identifier,
                "path": str(target),
                "size": total,
                "sha256": digest.hexdigest(),
            }
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
