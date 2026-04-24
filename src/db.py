"""
Database Layer — SQLite
========================
Stores alert events and metric snapshots for historical analysis.
"""

import sqlite3
from datetime import datetime


class Database:
    def __init__(self, path="data/events.db"):
        self.path = path
        self.conn = None

    def init(self):
        import os
        os.makedirs("data", exist_ok=True)
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp  TEXT,
                alert_type TEXT,
                severity   TEXT,
                src_ip     TEXT,
                dst_ip     TEXT,
                dst_port   INTEGER,
                protocol   TEXT,
                message    TEXT
            )
        """)
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS metrics (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                metric    TEXT,
                value     REAL
            )
        """)
        self.conn.commit()

    def insert_alert(self, data):
        self.conn.execute("""
            INSERT INTO alerts (timestamp, alert_type, severity, src_ip, dst_ip, dst_port, protocol, message)
            VALUES (:timestamp, :alert_type, :severity, :src_ip, :dst_ip, :dst_port, :protocol, :message)
        """, data)
        self.conn.commit()

    def insert_metric(self, metric, value):
        self.conn.execute(
            "INSERT INTO metrics (timestamp, metric, value) VALUES (?, ?, ?)",
            (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), metric, value)
        )
        self.conn.commit()

    def get_alerts(self, severity=None):
        if severity:
            return self.conn.execute(
                "SELECT * FROM alerts WHERE severity=? ORDER BY timestamp DESC", (severity,)
            ).fetchall()
        return self.conn.execute("SELECT * FROM alerts ORDER BY timestamp DESC").fetchall()

    def get_alert_counts_by_type(self):
        rows = self.conn.execute(
            "SELECT alert_type, COUNT(*) as cnt FROM alerts GROUP BY alert_type ORDER BY cnt DESC"
        ).fetchall()
        return {r["alert_type"]: r["cnt"] for r in rows}

    def get_top_ips(self, n=5):
        rows = self.conn.execute(
            "SELECT src_ip, COUNT(*) as cnt FROM alerts GROUP BY src_ip ORDER BY cnt DESC LIMIT ?", (n,)
        ).fetchall()
        return [(r["src_ip"], r["cnt"]) for r in rows]
