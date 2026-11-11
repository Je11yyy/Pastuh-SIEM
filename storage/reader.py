import json
from pathlib import Path

class BaselineReader():
    """CLass to auto read baseline file into memmory"""
    def __init__(self, path: Path) -> None:
        self.baseline_path = path

    def read_file(self) -> dict | None:
        try:
            with open (self.baseline_path, 'r', encoding='utf-8') as file:
                base = json.load(file)
            return base
        except FileNotFoundError:
            return None