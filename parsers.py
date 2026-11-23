import re
from datetime import datetime, timedelta, timezone
from time import mktime
from zoneinfo import ZoneInfo

from config import SSH_TIMEZONE

MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

SSHD_SYSLOG = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd(?:-session)?(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
SSHD_FAILED = re.compile(
    r"\bFailed (?P<method>password|publickey|keyboard-interactive/pam) for "
    r"(?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
SSHD_ACCEPTED = re.compile(
    r"\bAccepted (?P<method>password|publickey|keyboard-interactive/pam) for "
    r"(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
SSHD_INVALID = re.compile(r"\bInvalid user (?P<user>\S+) from (?P<ip>\S+)")
SSHD_TIME = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})$"
)

APACHE_LINE = re.compile(
    r'^(?P<ip>\S+) (?P<ident>\S+) (?P<user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<request>[^"]*)" (?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?P<referer>[^"]*)" "(?P<agent>[^"]*)")?\s*$'
)
APACHE_TIME = re.compile(
    r"^(?P<day>\d{2})/(?P<mon>[A-Z][a-z]{2})/(?P<year>\d{4}):"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2}) "
    r"(?P<offset>[+-]\d{4})$"
)


def parse_sshd(line):
    match = SSHD_SYSLOG.match(line)
    if match is None:
        message, event_time = line, None
    else:
        message, event_time = match.group("msg"), sshd_time(match.group("ts"), SSH_TIMEZONE)

    failed = SSHD_FAILED.search(message)
    if failed is not None:
        return {
            "event_time": event_time,
            "action": "ssh_login_failed",
            "user": failed.group("user"),
            "ip": failed.group("ip"),
            "port": int(failed.group("port")),
            "method": failed.group("method"),
            "invalid_user": failed.group("invalid") is not None,
        }

    accepted = SSHD_ACCEPTED.search(message)
    if accepted is not None:
        return {
            "event_time": event_time,
            "action": "ssh_login_accepted",
            "user": accepted.group("user"),
            "ip": accepted.group("ip"),
            "port": int(accepted.group("port")),
            "method": accepted.group("method"),
        }

    invalid = SSHD_INVALID.search(message)
    if invalid is not None:
        return {
            "event_time": event_time,
            "action": "ssh_invalid_user",
            "user": invalid.group("user"),
            "ip": invalid.group("ip"),
        }

    return None


def parse_apache(line):
    match = APACHE_LINE.match(line)
    if match is None:
        return None

    method, target, protocol = split_request(match.group("request"))
    return {
        "event_time": apache_time(match.group("time")),
        "action": "http_request",
        "ip": match.group("ip"),
        "user": dash(match.group("user")),
        "method": method,
        "target": target,
        "protocol": protocol,
        "http_status": int(match.group("status")),
        "size": None if match.group("size") == "-" else int(match.group("size")),
        "referer": dash(match.group("referer")),
        "user_agent": dash(match.group("agent")),
    }


def sshd_time(text, timezone_name=None):
    match = SSHD_TIME.match(text)
    if match is None or match.group("mon") not in MONTHS:
        return None

    if timezone_name is not None:
        source_zone = ZoneInfo(timezone_name)
        current_year = datetime.now(source_zone).year
    else:
        source_zone = None
        current_year = datetime.now().year

    now = datetime.now(timezone.utc).timestamp()
    for year in (current_year, current_year - 1):
        try:
            if source_zone is None:
                stamp = mktime(
                    (
                        year,
                        MONTHS[match.group("mon")],
                        int(match.group("day")),
                        int(match.group("hour")),
                        int(match.group("minute")),
                        int(match.group("second")),
                        0, 0, -1,
                    )
                )
            else:
                stamp = datetime(
                    year,
                    MONTHS[match.group("mon")],
                    int(match.group("day")),
                    int(match.group("hour")),
                    int(match.group("minute")),
                    int(match.group("second")),
                    tzinfo=source_zone,
                ).timestamp()
        except (OverflowError, ValueError):
            return None
        if stamp <= now + 86_400:
            return stamp
    return None


def apache_time(text):
    """`16/Nov/2026:09:00:01 +0000` -> epoch, without the locale."""
    match = APACHE_TIME.match(text)
    if match is None or match.group("mon") not in MONTHS:
        return None

    offset = match.group("offset")
    sign = 1 if offset[0] == "+" else -1
    zone = timezone(sign * timedelta(hours=int(offset[1:3]), minutes=int(offset[3:5])))
    try:
        stamp = datetime(
            int(match.group("year")),
            MONTHS[match.group("mon")],
            int(match.group("day")),
            int(match.group("hour")),
            int(match.group("minute")),
            int(match.group("second")),
            tzinfo=zone,
        )
    except ValueError:
        return None
    return stamp.timestamp()


def split_request(raw):
    parts = raw.split(" ")
    if len(parts) == 3 and all(parts):
        return parts[0], parts[1], parts[2]
    return None, raw or None, None


def dash(value):
    return None if value is None or value == "-" else value


PARSERS = {"sshd": parse_sshd, "apache": parse_apache}


def parse(kind, line):
    parser = PARSERS.get(kind)
    return None if parser is None else parser(line)
