# SIEM-Style Log Monitoring and Threat Detection Lab

A beginner-friendly cybersecurity project that demonstrates basic security log monitoring, parsing, alert generation, and incident triage using Python.

> **Project scope:** This repository is a local learning simulation. It analyses the included sample authentication logs; it does not connect to a live SIEM platform or a real Wazuh deployment. Do not describe it as hands-on Wazuh experience unless you separately install and use Wazuh.

## Objectives
- Review authentication events from sample system logs.
- Identify repeated failed login attempts.
- Flag successful logins following repeated failures.
- Detect privileged-command activity in the sample data.
- Generate a structured JSON alert report for basic triage.

## Sample JSON Alert Output

```json
[
  {
    "alert_type": "repeated_failed_logins",
    "severity": "high",
    "source_ip": "192.0.2.10",
    "event_count": 5,
    "description": "5 failed login attempts were found for this source IP."
  },
  {
    "alert_type": "successful_login_after_repeated_failures",
    "severity": "medium",
    "source_ip": "192.0.2.10",
    "event_count": 6,
    "description": "A successful login followed multiple failed attempts from the same IP."
  },
  {
    "alert_type": "privileged_command_review",
    "severity": "low",
    "source_ip": null,
    "event_count": 1,
    "description": "Review privileged command activity: /usr/bin/systemctl status ssh"
  }
]
```

## Project structure
```text
siem-log-monitoring-lab/
├── README.md
├── requirements.txt
├── main.py
├── sample_logs/
│   └── auth.log
└── reports/
    └── alerts.json
```

## Requirements
- Python 3.9+
- No third-party packages required.

## Run
From the project directory:

```bash
python main.py
```

The script reads `sample_logs/auth.log`, prints findings, and writes `reports/alerts.json`.

## Detection logic
1. **Repeated failed logins:** five or more failed login events from the same source IP within the sample.
2. **Success after failures:** a successful login from an IP that previously generated at least three failed attempts.
3. **Privileged command activity:** a `sudo` command event is highlighted for review. This is an informational alert, not proof of malicious activity.

Thresholds are simple demonstration rules, not production detection rules. The sample log entries are synthetic and contain documentation-only IP addresses.

## Example output
The script creates `reports/alerts.json` with alert type, source IP, event count, severity, and a short explanation.

## Learning outcomes
- Basic log parsing and event normalization.
- Rule-based security monitoring.
- Alert triage and false-positive awareness.
- Structured security reporting.

## Limitations and next steps
- Uses synthetic sample logs, not live endpoint telemetry.
- Does not perform network monitoring or malware analysis.
- Does not replace a SIEM platform.
- A natural next step is to deploy Wazuh in a lab, collect endpoint events, and document genuine screenshots and alerts.

## Suggested GitHub description
A Python-based SIEM-style security log monitoring lab that analyses sample authentication events, detects suspicious patterns, and generates JSON alerts for beginner SOC practice.
