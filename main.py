#!/usr/bin/env python3
"""SIEM-style sample authentication log analyser.

This is a local educational simulation, not a production SIEM connector.
"""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
LOG_FILE = BASE_DIR / "sample_logs" / "auth.log"
REPORT_FILE = BASE_DIR / "reports" / "alerts.json"

# Example format:
# 2026-12-10T09:01:00Z sshd: Failed password for invalid user admin from 192.0.2.10 port 50122
FAILED_RE = re.compile(r"Failed password .* from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})")
SUCCESS_RE = re.compile(r"Accepted password .* from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})")
SUDO_RE = re.compile(r"sudo:.*COMMAND=(?P<command>.+)$")


def parse_events(path: Path) -> list[dict]:
    events = []
    for line_number, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        timestamp = line.split(" ", 1)[0]
        event = {"line": line_number, "timestamp": timestamp, "raw": line}
        if match := FAILED_RE.search(line):
            event.update(type="failed_login", source_ip=match.group("ip"))
        elif match := SUCCESS_RE.search(line):
            event.update(type="successful_login", source_ip=match.group("ip"))
        elif match := SUDO_RE.search(line):
            event.update(type="sudo_command", command=match.group("command"))
        else:
            event.update(type="other")
        events.append(event)
    return events


def analyse(events: list[dict]) -> list[dict]:
    failed_by_ip = Counter(
        event["source_ip"] for event in events if event["type"] == "failed_login"
    )
    alerts = []

    for ip, count in sorted(failed_by_ip.items()):
        if count >= 5:
            alerts.append({
                "alert_type": "repeated_failed_logins",
                "severity": "high",
                "source_ip": ip,
                "event_count": count,
                "description": f"{count} failed login attempts were found for this source IP."
            })

    for event in events:
        if event["type"] == "successful_login" and failed_by_ip[event["source_ip"]] >= 3:
            alerts.append({
                "alert_type": "successful_login_after_repeated_failures",
                "severity": "medium",
                "source_ip": event["source_ip"],
                "event_count": failed_by_ip[event["source_ip"]] + 1,
                "description": "A successful login followed multiple failed attempts from the same IP."
            })

        if event["type"] == "sudo_command":
            alerts.append({
                "alert_type": "privileged_command_review",
                "severity": "low",
                "source_ip": None,
                "event_count": 1,
                "description": f"Review privileged command activity: {event['command']}"
            })

    return alerts


def main() -> None:
    if not LOG_FILE.exists():
        raise SystemExit(f"Sample log file not found: {LOG_FILE}")
    events = parse_events(LOG_FILE)
    alerts = analyse(events)

    REPORT_FILE.parent.mkdir(parents=True, exist_ok=True)
    REPORT_FILE.write_text(json.dumps(alerts, indent=2), encoding="utf-8")

    print(f"Events analysed: {len(events)}")
    print(f"Alerts generated: {len(alerts)}")
    for index, alert in enumerate(alerts, start=1):
        print(f"{index}. [{alert['severity'].upper()}] {alert['alert_type']} - {alert['description']}")
    print(f"\nJSON report saved to: {REPORT_FILE.relative_to(BASE_DIR)}")


if __name__ == "__main__":
    main()
