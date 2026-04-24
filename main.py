"""
Network Security Monitor & Alerting System
==========================================
Monitors network traffic logs, detects anomalies, triggers alerts,
stores events in SQLite, and generates HTML incident reports.

Usage:
    python main.py                  # Run with sample data
    python main.py --log path.csv   # Run with your own log file
    python main.py --live           # Simulate live monitoring
"""

import argparse
import time
from src.generator import generate_sample_logs
from src.analyzer import TrafficAnalyzer
from src.alerter import AlertManager
from src.db import Database
from src.reporter import generate_report


def run(log_path=None, live=False):
    print("\n" + "="*55)
    print("   NETWORK SECURITY MONITOR — Arun S (github.com/arunsomashekar7)")
    print("="*55)

    db = Database("data/events.db")
    db.init()

    alerter = AlertManager(db)
    analyzer = TrafficAnalyzer(alerter)

    # Load or generate logs
    if log_path:
        print(f"\n[*] Loading log file: {log_path}")
        import csv
        with open(log_path) as f:
            logs = list(csv.DictReader(f))
    else:
        print("\n[*] Generating sample network traffic logs...")
        logs = generate_sample_logs(500)

    if live:
        print("[*] Live monitoring mode — processing packets in real time...\n")
        for i, pkt in enumerate(logs):
            analyzer.process(pkt)
            time.sleep(0.02)
            if (i + 1) % 50 == 0:
                print(f"    Processed {i+1}/{len(logs)} packets...")
    else:
        print(f"[*] Batch processing {len(logs)} log entries...\n")
        for pkt in logs:
            analyzer.process(pkt)

    print("\n[*] Analysis complete.")
    print(f"    Total packets   : {analyzer.total}")
    print(f"    Alerts triggered: {alerter.alert_count}")
    print(f"    Suspicious IPs  : {len(analyzer.suspicious_ips)}")

    report_path = generate_report(db, analyzer, alerter)
    print(f"\n[*] Incident report saved → {report_path}")
    print("\n" + "="*55 + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Network Security Monitor")
    parser.add_argument("--log", help="Path to CSV log file", default=None)
    parser.add_argument("--live", action="store_true", help="Simulate live monitoring")
    args = parser.parse_args()
    run(log_path=args.log, live=args.live)
