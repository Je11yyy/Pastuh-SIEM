"""Rules: SSH brute force, HTTP statuses and the 403 flood."""

import time
from collections import deque

from config import (
    APACHE_ALERT_STATUSES,
    HOSTNAME,
    HTTP_FAIL_THRESHOLD,
    HTTP_FAIL_WINDOW,
    SSH_FAIL_THRESHOLD,
    SSH_FAIL_WINDOW,
)

MAX_TRACKED_IPS = 10_000


class Rules:
    def __init__(
        self,
        ssh_threshold=SSH_FAIL_THRESHOLD,
        http_threshold=HTTP_FAIL_THRESHOLD,
        ssh_window=SSH_FAIL_WINDOW,
        http_window=HTTP_FAIL_WINDOW,
        apache_statuses=APACHE_ALERT_STATUSES,
        cooldown=None,
    ):
        if ssh_threshold < 1:
            raise ValueError("ssh_threshold must be at least 1")
        if ssh_window <= 0:
            raise ValueError("ssh_window must be positive")
        if http_threshold < 1:
            raise ValueError("http_threshold must be at least 1")
        if http_window <= 0:
            raise ValueError("http_window must be positive")

        self.ssh_threshold = ssh_threshold
        self.http_threshold = http_threshold
        self.ssh_window = float(ssh_window)
        self.http_window = float(http_window)
        self.cooldown = self.ssh_window if cooldown is None else float(cooldown)
        self.apache_statuses = set(int(status) for status in apache_statuses)
        self.attempts = {}
        self.forbidden = {}
        self.last_alert = {}
        self.last_alert_http = {}

    def observe(self, record):
        """Return zero or more alert records for one parsed log record."""
        if record.get("status") != "ok":
            return []

        if record.get("source") == "sshd":
            return self.ssh_rule(record)
        if record.get("source") == "apache":
            return self.http_rule(record) + self.http_rule_403(record)
        return []

    def ssh_rule(self, record):
        if record.get("action") != "ssh_login_failed":
            return []

        ip = record.get("ip")
        if not ip:
            return []

        event_time = record.get("timestamp")
        if not isinstance(event_time, (int, float)):
            event_time = time.time()

        if ip not in self.attempts:
            if len(self.attempts) >= MAX_TRACKED_IPS:
                oldest = next(iter(self.attempts))
                self.attempts.pop(oldest, None)
                self.last_alert.pop(oldest, None)
            self.attempts[ip] = deque()

        history = self.attempts[ip]
        start = event_time - self.ssh_window
        while history and history[0] < start:
            history.popleft()
        history.append(event_time)

        if len(history) < self.ssh_threshold:
            return []

        last = self.last_alert.get(ip)
        if last is not None and event_time - last < self.cooldown:
            return []
        self.last_alert[ip] = event_time

        return [
            self.alert(
                record,
                rule="ssh_bruteforce",
                severity="high",
                description=f"{len(history)} failed SSH logins from {ip} within {self.ssh_window:.0f}s",
                extra={
                    "ip": ip,
                    "user": record.get("user"),
                    "attempts": len(history),
                    "window_seconds": self.ssh_window,
                    "first_seen": history[0],
                    "last_seen": history[-1],
                },
            )
        ]

    def http_rule(self, record):
        status = record.get("http_status")
        if status not in self.apache_statuses:
            return []

        return [
            self.alert(
                record,
                rule="http_error_status",
                severity="high" if status >= 500 else "medium",
                description=f"HTTP {status} on {record.get('target')} from {record.get('ip')}",
                extra={
                    "ip": record.get("ip"),
                    "user": record.get("user"),
                    "method": record.get("method"),
                    "target": record.get("target"),
                    "http_status": status,
                },
            )
        ]

    def http_rule_403(self, record):
        if record.get("http_status") != 403:
            return []

        ip = record.get("ip")
        if not ip:
            return []

        event_time = record.get("timestamp")
        if not isinstance(event_time, (int, float)):
            event_time = time.time()

        if ip not in self.forbidden:
            if len(self.forbidden) >= MAX_TRACKED_IPS:
                oldest = next(iter(self.forbidden))
                self.forbidden.pop(oldest, None)
                self.last_alert_http.pop(oldest, None)
            self.forbidden[ip] = deque()

        history = self.forbidden[ip]
        start = event_time - self.http_window
        while history and history[0] < start:
            history.popleft()
        history.append(event_time)

        if len(history) < self.http_threshold:
            return []

        last = self.last_alert_http.get(ip)
        if last is not None and event_time - last < self.cooldown:
            return []
        self.last_alert_http[ip] = event_time

        return [
            self.alert(
                record,
                rule="http_403_flood",
                severity="high",
                description=f"{len(history)} HTTP 403 responses from {ip} within {self.http_window:.0f}s",
                extra={
                    "ip": ip,
                    "user": record.get("user"),
                    "attempts": len(history),
                    "window_seconds": self.http_window,
                    "first_seen": history[0],
                    "last_seen": history[-1],
                },
            )
        ]


    @staticmethod
    def alert(record, rule, severity, description, extra):
        return {
            "timestamp": record.get("timestamp", time.time()),
            "ingested_at": time.time(),
            "host": HOSTNAME,
            "source": "rule_engine",
            "action": "alert",
            "status": "alert",
            "rule": rule,
            "severity": severity,
            "description": description,
            "path": record.get("path"),
            "offset": record.get("offset"),
            **extra,
        }
