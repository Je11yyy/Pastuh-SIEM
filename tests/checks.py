#!/usr/bin/env python3
import hashlib
import json
import os
import sys
import tempfile
import threading
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import config
from collectors.log_tail import LogTailer
from manage import enroll_file, load_entries, remove_entry
from models import STOP, queue_logs
from parsers import MONTHS, parse, sshd_time
from processing.rules import Rules
from processing.work_files import MyWorker
from storage.reader import BaselineReader, baseline_key
from storage.writer import JsonlWriter
from storage.versions import VersionStore
from watchdog.events import (
    DirCreatedEvent,
    DirDeletedEvent,
    FileCreatedEvent,
    FileDeletedEvent,
    FileMovedEvent,
)

RESULTS = []
WORK = Path(tempfile.mkdtemp(prefix="siem-checks-"))


def check(label, ok):
    RESULTS.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + label)


def section(name):
    print(f"\n== {name}")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_worker(items, base_hash=None, rules=None, name="worker"):
    folder = WORK / name
    folder.mkdir(parents=True, exist_ok=True)
    journal = folder / f"events-{len(list(folder.iterdir()))}.jsonl"
    writer = JsonlWriter(journal, 1_000_000, 2)
    thread = threading.Thread(
        target=MyWorker.work_queue, args=(writer, base_hash, rules), daemon=True
    )
    thread.start()
    for item in items:
        queue_logs.put(item)
    queue_logs.put(STOP)
    thread.join(30)
    records = [json.loads(line) for line in journal.read_text().splitlines() if line]
    return records, thread


def test_baseline():
    section("baseline")
    folder = WORK / "baseline"
    folder.mkdir()
    baseline = folder / "baseline.json"
    file_path = folder / "trusted.txt"
    file_path.write_text("v1")

    result = enroll_file(baseline, file_path, 128_000)
    check("enroll new file", result["created"] and result["sha256"] == sha(file_path))
    check("second enroll updates", enroll_file(baseline, file_path, 128_000)["created"] is False)
    check("one entry", len(load_entries(baseline)) == 1)
    check("canonical key", list(load_entries(baseline))[0] == baseline_key(file_path))

    removed = remove_entry(baseline, file_path)
    check("remove entry, keep file", removed["remaining"] == 0 and file_path.exists())
    check("baseline empty", load_entries(baseline) == {})

    link = folder / "link.txt"
    os.symlink(file_path, link)
    for label, action in (
        ("remove unknown entry fails", lambda: remove_entry(baseline, file_path)),
        ("symlink refused", lambda: enroll_file(baseline, link, 128_000)),
        ("missing file refused", lambda: enroll_file(baseline, folder / "no.txt", 128_000)),
    ):
        try:
            action()
            check(label, False)
        except ValueError:
            check(label, True)

    real = folder / "real"
    real.mkdir()
    (real / "a.txt").write_text("x")
    link_dir = folder / "linkdir"
    os.symlink(real, link_dir)
    duplicate = folder / "dup.json"
    duplicate.write_text(json.dumps({str(real / "a.txt"): "a" * 64, str(link_dir / "a.txt"): "b" * 64}))
    try:
        BaselineReader(duplicate).read_file()
        check("duplicate keys rejected", False)
    except ValueError:
        check("duplicate keys rejected", True)


def test_versions():
    section("versions")
    folder = WORK / "versions"
    watch = folder / "watch"
    backup = folder / "backups"
    staging = folder / "staging"
    outside = folder / "outside"
    watch.mkdir(parents=True)
    outside.mkdir()
    source = watch / "nested" / "sample.txt"
    source.parent.mkdir()
    source.write_text("version one")

    old_targets = list(config.TARGETS)
    config.TARGETS[:] = [{"path": str(watch), "recursive": True}]
    store = VersionStore(backup, staging, watch, scope_check=config.in_scope)
    first = store.snapshot(source)
    check(
        "snapshot stores size and SHA-256",
        first["size"] == len(b"version one") and first["sha256"] == sha(source),
    )
    check("snapshot content is stored", (backup / "objects" / f"{first['id']}.bin").read_bytes() == b"version one")

    source.write_text("version two")
    second = store.snapshot(source)
    listed = store.list_versions(source)
    check("versions list newest first", [item["id"] for item in listed] == [second["id"], first["id"]])

    restored = store.restore(first["id"])
    staged = staging / "nested" / "sample.txt"
    check(
        "restore recreates source-relative path",
        Path(restored["path"]) == staging.resolve() / "nested" / "sample.txt",
    )
    check("restore SHA-256 matches snapshot", sha(staged) == first["sha256"])
    check("restore does not overwrite source", source.read_text() == "version two")
    try:
        store.restore(second["id"])
        check("existing staging target is refused", False)
    except ValueError:
        check("existing staging target is refused", True)

    link = watch / "link.txt"
    os.symlink(source, link)
    directory = watch / "directory"
    directory.mkdir()
    large = watch / "large.bin"
    large.write_bytes(b"x" * (1_048_576 + 1))
    for label, action in (
        ("symlink snapshot refused", lambda: store.snapshot(link)),
        ("directory snapshot refused", lambda: store.snapshot(directory)),
        ("oversized snapshot refused", lambda: store.snapshot(large)),
        ("outside watch root refused", lambda: store.snapshot(outside / "file.txt")),
    ):
        try:
            action()
            check(label, False)
        except ValueError:
            check(label, True)

    capped = VersionStore(
        folder / "capped-backups",
        folder / "capped-staging",
        watch,
        max_versions=2,
        scope_check=config.in_scope,
    )
    one = capped.snapshot(source)
    two = capped.snapshot(source)
    try:
        capped.snapshot(source)
        check("snapshot cap refuses without deleting old versions", False)
    except ValueError:
        remaining = capped.list_versions()
        check(
            "snapshot cap refuses without deleting old versions",
            len(remaining) == 2 and {item["id"] for item in remaining} == {one["id"], two["id"]},
        )
    capped.delete_version(one["id"])
    three = capped.snapshot(source)
    remaining = capped.list_versions()
    check(
        "explicit version deletion frees one slot",
        len(remaining) == 2
        and {item["id"] for item in remaining} == {two["id"], three["id"]},
    )

    tampered = backup / "objects" / f"{second['id']}.bin"
    tampered.write_bytes(b"x" * second["size"])
    staged.unlink()
    try:
        store.restore(second["id"])
        check("tampered snapshot content refused", False)
    except ValueError:
        check("tampered snapshot content refused", not staged.exists())

    manifest_path = backup / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["snapshots"][0]["path"] = "../../escape.txt"
    manifest_path.write_text(json.dumps(manifest))
    try:
        store.restore(first["id"])
        check("manifest path traversal refused", False)
    except ValueError:
        check("manifest path traversal refused", not (folder / "escape.txt").exists())

    config.TARGETS[:] = old_targets


SSHD_FAILED = (
    "Nov 16 09:00:01 host sshd[1234]: "
    "Failed password for invalid user admin from 203.0.113.9 port 4022 ssh2"
)


def test_parsers():
    section("parsers")
    failed = parse("sshd", SSHD_FAILED)
    check("sshd failed parsed", failed["action"] == "ssh_login_failed")
    check("sshd user and ip", failed["user"] == "admin" and failed["ip"] == "203.0.113.9")
    check("sshd port and time", failed["port"] == 4022 and isinstance(failed["event_time"], float))
    zone = ZoneInfo("Europe/Chisinau")
    now = datetime.now(zone)
    month = next(name for name, number in MONTHS.items() if number == now.month)
    text = f"{month} {now.day} 12:00:00"
    expected = datetime(now.year, now.month, now.day, 12, tzinfo=zone).timestamp()
    check("sshd source timezone", sshd_time(text, "Europe/Chisinau") == expected)
    check(
        "sshd accepted parsed",
        parse("sshd", "Nov 16 09:00:02 h sshd-session[9]: Accepted password for demo from 192.0.2.50 port 51000 ssh2")["action"]
        == "ssh_login_accepted",
    )
    check("sshd noise ignored", parse("sshd", "Nov 16 09:00:03 h sshd[1]: Server listening on port 22.") is None)

    combined = parse(
        "apache",
        '192.0.2.50 - demo [16/Nov/2026:09:00:01 +0000] "GET /index.html HTTP/1.1" 200 1043 "-" "curl/8.5.0"',
    )
    check("apache parsed", combined["http_status"] == 200 and combined["target"] == "/index.html")
    check("apache size and agent", combined["size"] == 1043 and combined["user_agent"] == "curl/8.5.0")
    check("apache noise ignored", parse("apache", "not an access log") is None)


def test_tailer():
    section("tailer")
    folder = WORK / "tailer"
    folder.mkdir()
    log = folder / "auth.log"
    cursors = folder / "cursors"
    log.write_text("line1\nline2\npart")

    lines = []
    tailer = LogTailer([{"kind": "sshd", "path": str(log)}], cursors, emit=lines.append)
    tailer.poll_once()
    check("complete lines emitted", [line["raw"] for line in lines] == ["line1", "line2"])
    check("offsets are bytes", [line["offset"] for line in lines] == [0, 6])

    cursor = json.loads(next(cursors.glob("*.json")).read_text())
    check("cursor outside journal", cursor["path"] == str(Path(os.path.realpath(log))))
    check("cursor points at partial line", cursor["offset"] == 12)

    with open(log, "a", encoding="utf-8") as handle:
        handle.write("ial\n")
    tailer.poll_once()
    check("partial line completed", lines[-1]["raw"] == "partial" and lines[-1]["offset"] == 12)
    check("no line twice", len(lines) == 3)

    resumed = []
    LogTailer([{"kind": "sshd", "path": str(log)}], cursors, emit=resumed.append).poll_once()
    check("restart resumes", resumed == [])

    os.replace(log, folder / "auth.log.1")
    log.write_text("fresh\n")
    rotated = []
    LogTailer([{"kind": "sshd", "path": str(log)}], cursors, emit=rotated.append).poll_once()
    check("rotation starts at zero", [line["raw"] for line in rotated] == ["fresh"])

    with open(log, "a", encoding="utf-8") as handle:
        handle.write("second\nthird\n")
    after = LogTailer([{"kind": "sshd", "path": str(log)}], cursors, emit=rotated.append)
    after.poll_once()
    with open(log, "w", encoding="utf-8") as handle:
        handle.write("short\n")
    after.poll_once()
    check("truncation starts at zero", rotated[-1]["raw"] == "short" and rotated[-1]["offset"] == 0)


def test_rules():
    section("rules")
    rules = Rules(ssh_threshold=5, ssh_window=60, apache_statuses=[401, 500])

    def fail(ip, stamp):
        return {
            "timestamp": stamp,
            "source": "sshd",
            "action": "ssh_login_failed",
            "status": "ok",
            "ip": ip,
            "user": "root",
        }

    alerts = [rules.observe(fail("203.0.113.9", 1000 + i)) for i in range(5)]
    check("no alert below threshold", all(not a for a in alerts[:4]))
    check("alert at threshold", len(alerts[4]) == 1 and alerts[4][0]["rule"] == "ssh_bruteforce")
    check("cooldown holds", rules.observe(fail("203.0.113.9", 1005)) == [])
    other = [rules.observe(fail("198.51.100.7", 1000 + i)) for i in range(5)]
    check("per-ip counting", len([a for a in other if a]) == 1)

    slow = Rules(ssh_threshold=5, ssh_window=60, apache_statuses=[])
    slow_alerts = [slow.observe(fail("203.0.113.10", 1000 + i * 30)) for i in range(5)]
    check("window expires", all(not a for a in slow_alerts))

    http = {"timestamp": 1.0, "source": "apache", "action": "http_request", "status": "ok", "http_status": 500}
    check("500 alerts", rules.observe(http)[0]["severity"] == "high")
    check("401 alerts", rules.observe({**http, "http_status": 401})[0]["severity"] == "medium")
    check("200 is quiet", rules.observe({**http, "http_status": 200}) == [])

    check("403 not in default statuses", 403 not in config.APACHE_ALERT_STATUSES)

    def forbidden(ip, stamp, status=403):
        return {"timestamp": stamp, "source": "apache", "action": "http_request",
                "status": "ok", "http_status": status, "ip": ip, "target": "/admin"}

    flood = Rules(http_threshold=3, http_window=60, apache_statuses=[])
    check("single 403 is quiet", flood.observe(forbidden("192.0.2.6", 1.0)) == [])
    below = [flood.observe(forbidden("192.0.2.7", 2.0 + i)) for i in range(2)]
    check("403 below threshold quiet", all(not a for a in below))
    third = flood.observe(forbidden("192.0.2.7", 4.0))
    check("403 flood at threshold", len(third) == 1 and third[0]["rule"] == "http_403_flood")
    check("403 cooldown holds", flood.observe(forbidden("192.0.2.7", 5.0)) == [])
    check("403 per-ip counting", flood.observe(forbidden("192.0.2.8", 6.0)) == [])

    spread = Rules(http_threshold=3, http_window=10, apache_statuses=[])
    wide = [spread.observe(forbidden("192.0.2.9", 100.0 + i * 20)) for i in range(3)]
    check("403 window expires", all(not a for a in wide))

    other_codes = Rules(http_threshold=2, http_window=60, apache_statuses=[])
    other_codes.observe(forbidden("192.0.2.11", 700.0, status=200))
    check("200 not counted for 403", other_codes.observe(forbidden("192.0.2.11", 701.0)) == [])

    mixed = Rules(ssh_threshold=2, http_threshold=2, ssh_window=60, http_window=60,
                  apache_statuses=[])
    mixed.observe(fail("198.51.100.20", 500.0))
    ssh_alert = mixed.observe(fail("198.51.100.20", 501.0))
    mixed.observe(forbidden("198.51.100.20", 502.0))
    flood_403 = mixed.observe(forbidden("198.51.100.20", 503.0))
    check("ssh alert fires", len(ssh_alert) == 1)
    check("ssh alert does not mute 403",
          len(flood_403) == 1 and flood_403[0]["rule"] == "http_403_flood")


def test_pipeline():
    section("pipeline")
    rules = Rules(ssh_threshold=5, ssh_window=60, apache_statuses=[500])
    lines = [
        {"source": "sshd", "path": "/logs/auth.log", "offset": i * 100,
         "raw": f"Failed password for root from 203.0.113.9 port {4000 + i} ssh2"}
        for i in range(5)
    ]
    lines.append({"source": "apache", "path": "/logs/access.log", "offset": 0,
                  "raw": '192.0.2.50 - - [16/Nov/2026:09:00:01 +0000] "GET /x HTTP/1.1" 500 12'})
    lines.append({"source": "sshd", "path": "/logs/auth.log", "offset": 999, "raw": "noise"})

    records, thread = run_worker(lines, rules=rules, name="pipeline")
    check("worker stops on sentinel", not thread.is_alive())
    logs = [r for r in records if r["source"] in ("sshd", "apache")]
    check("every log line stored", len(logs) == 7)
    check("record keeps offset", logs[0]["offset"] == 0)
    check("normalized action", logs[0]["action"] == "ssh_login_failed")
    check("unknown line kept", [r for r in records if r["status"] == "unparsed"][0]["raw"] == "noise")
    alerts = [r for r in records if r["action"] == "alert"]
    check("two alerts", sorted(a["rule"] for a in alerts) == ["http_error_status", "ssh_bruteforce"])


def test_fim():
    section("fim")
    root = WORK / "watched"
    root.mkdir()
    outside = WORK / "outside"
    outside.mkdir()
    config.TARGETS[:] = [{"path": str(root), "recursive": True}]

    check("in scope", config.in_scope(root / "a.txt"))
    check("out of scope", not config.in_scope(outside / "a.txt"))

    trusted = root / "trusted.txt"
    trusted.write_text("v1")
    unknown = root / "unknown.txt"
    unknown.write_text("n")
    changed = root / "changed.txt"
    changed.write_text("v2")
    gone = root / "gone.txt"
    gone.write_text("bye")
    link = root / "link.txt"
    os.symlink(trusted, link)
    big = root / "big.bin"
    big.write_bytes(b"x" * 130_000)

    baseline = {
        baseline_key(trusted): sha(trusted),
        baseline_key(changed): "0" * 64,
        baseline_key(gone): sha(gone),
    }
    records, _ = run_worker(
        [
            FileCreatedEvent(str(trusted)),
            FileCreatedEvent(str(unknown)),
            FileCreatedEvent(str(unknown)),
            FileCreatedEvent(str(changed)),
            FileCreatedEvent(str(big)),
            FileCreatedEvent(str(link)),
            FileDeletedEvent(str(gone)),
            DirDeletedEvent(str(root / "sub")),
        ],
        base_hash=baseline,
        name="fim",
    )

    def statuses(name):
        return [r["status"] for r in records if r.get("path") and Path(r["path"]).name == name]

    check("unchanged suppressed", statuses("trusted.txt") == [])
    check("first seen is UNKNOWN", statuses("unknown.txt") == ["UNKNOWN"])
    check("duplicate deduplicated", len(statuses("unknown.txt")) == 1)
    check("changed detected", statuses("changed.txt") == ["CHANGED"])
    check("too large", statuses("big.bin") == ["TOO_LARGE"])
    check("symlink skipped", statuses("link.txt") == ["SKIPPED"])
    check("deleted file detected", statuses("gone.txt") == ["DELETED"])
    check("directory delete skipped", statuses("sub") == ["SKIPPED"])


def main():
    print(f"checks in {WORK}")
    for step in (
        test_baseline,
        test_versions,
        test_parsers,
        test_tailer,
        test_rules,
        test_pipeline,
        test_fim,
    ):
        try:
            step()
        except Exception as error:
            import traceback

            traceback.print_exc()
            check(f"{step.__name__} crashed: {error}", False)

    print(f"\n{sum(RESULTS)}/{len(RESULTS)} checks passed")
    return 0 if all(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
