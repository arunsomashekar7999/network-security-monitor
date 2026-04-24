# 🔒 Network Security Monitor & Alerting System

A Python-based network traffic monitoring and alerting pipeline that ingests packet log data, applies rule-based anomaly detection, triggers real-time alerts, persists events to SQLite, and generates structured HTML incident reports.

Built as part of academic cybersecurity projects at RNSIT Bengaluru.

---

## Features

- **Real-time alert engine** — detects suspicious IPs, port scans, packet floods, and data exfiltration patterns
- **Rule-based anomaly detection** — threshold-driven detection with CRITICAL / HIGH / MEDIUM severity levels
- **SQLite persistence** — stores all alert events and metrics for historical trend analysis
- **HTML incident reports** — auto-generated SOC-style reports with event tables, top offenders, and protocol stats
- **Batch & live modes** — process log files in bulk or simulate live packet-by-packet monitoring

---

## Tech Stack

| Layer | Technology |
|---|---|
| Language | Python 3.8+ |
| Storage | SQLite (via `sqlite3`) |
| Analysis | Custom rule engine |
| Reporting | HTML + CSS (no external deps) |
| Input | CSV log files / generated sample data |

---

## Project Structure

```
network-security-monitor/
├── main.py                  # Entry point
├── src/
│   ├── generator.py         # Sample traffic log generator
│   ├── analyzer.py          # Anomaly detection engine
│   ├── alerter.py           # Alert manager (console + DB)
│   ├── db.py                # SQLite database layer
│   └── reporter.py          # HTML report generator
├── data/                    # SQLite DB stored here
├── reports/                 # Generated HTML reports
└── requirements.txt
```

---

## Quick Start

```bash
# Clone the repo
git clone https://github.com/arunsomashekar7/network-security-monitor.git
cd network-security-monitor

# No external dependencies required — uses Python stdlib only
# Run with generated sample data
python main.py

# Run in live simulation mode
python main.py --live

# Run with your own CSV log file
python main.py --log path/to/your/logs.csv
```

### CSV Log Format

If using your own log file, the CSV should have these columns:
```
timestamp, src_ip, dst_ip, protocol, src_port, dst_port, packet_size, flags
```

---

## Detection Rules

| Rule | Trigger | Severity |
|---|---|---|
| SUSPICIOUS_IP | Traffic from known malicious IP ranges | HIGH |
| SUSPICIOUS_PORT | Connection to known C2/malware ports (4444, 1337, etc.) | HIGH |
| PORT_SCAN | Single IP touching >10 unique destination ports | CRITICAL |
| PACKET_FLOOD | Single IP sending >30 packets in session | MEDIUM |
| LARGE_PACKET | Packet size >5000 bytes (possible exfiltration) | MEDIUM |

---

## Sample Output

```
=======================================================
   NETWORK SECURITY MONITOR — Arun S
=======================================================

[*] Generating sample network traffic logs...
[*] Batch processing 500 log entries...

  [HIGH] 2026-04-24 10:01:03 | SUSPICIOUS_IP | Traffic from known suspicious IP 10.0.0.99
  [CRITICAL] 2026-04-24 10:01:07 | PORT_SCAN | Port scan detected from 10.0.0.99 — 14 unique ports
  [HIGH] 2026-04-24 10:01:18 | SUSPICIOUS_PORT | Connection to suspicious port 4444 from 192.168.1.12

[*] Analysis complete.
    Total packets   : 500
    Alerts triggered: 23
    Suspicious IPs  : 4

[*] Incident report saved → reports/incident_report_20260424_100130.html
```

---

## Author

**Arun S** — Cybersecurity Undergraduate, RNSIT Bengaluru  
[linkedin.com/in/arunsomashekar7](https://linkedin.com/in/arunsomashekar7) | [github.com/arunsomashekar7](https://github.com/arunsomashekar7)
