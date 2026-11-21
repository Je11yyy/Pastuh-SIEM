import json
import os
import re
from pathlib import Path

DIGEST_PATTERN = re.compile(r"[0-9a-fA-F]{64}")


def baseline_key(path):
    """Canonical baseline key: one spelling per file, never two."""
    return str(Path(os.path.realpath(os.fspath(path))))


class BaselineReader:
    """Load the operator-approved baseline file and validate it."""

    def __init__(self, path):
        self.baseline_path = path

    def read_file(self):
        """Return {canonical_path: digest}; None if missing, ValueError if malformed."""
        try:
            with open(self.baseline_path, "r", encoding="utf-8") as file:
                base = json.load(file)
        except FileNotFoundError:
            return None

        if not isinstance(base, dict):
            raise ValueError("Baseline JSON root must be an object")

        normalized = {}
        for file_path, digest in base.items():
            if not isinstance(file_path, str) or not file_path:
                raise ValueError(f"Baseline path must be a non-empty string: {file_path!r}")
            if not Path(file_path).is_absolute():
                raise ValueError(f"Baseline path must be absolute: {file_path!r}")
            if not isinstance(digest, str) or DIGEST_PATTERN.fullmatch(digest) is None:
                raise ValueError(f"Invalid SHA-256 digest for baseline path: {file_path}")

            path_key = baseline_key(file_path)
            if path_key in normalized:
                raise ValueError(f"Duplicate baseline entries after normalization: {path_key!r}")
            normalized[path_key] = digest.lower()

        return normalized
