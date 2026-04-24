"""
Alert Manager
=============
Receives anomaly events from the analyzer, prints real-time alerts
to console, and persists them to the database.
"""

from datetime import datetime

SEVERITY_MAP = {
    "SUSPICIOUS_IP":   "HIGH",
    "SUSPICIOUS_PORT": "HIGH",
    "PORT_SCAN":       "CRITICAL",
    "PACKET_FLOOD":    "MEDIUM",
    "LARGE_PACKET":    "MEDIUM",
}

COLORS = {
    "CRITICAL": "\033[91m",   # red
    "HIGH":     "\033[93m",   # yellow
    "MEDIUM":   "\033[94m",   # blue
    "RESET":    "\033[0m",
}


class AlertManager:
    def __init__(self, db):
        self.db = db
        self.alert_count = 0
        self._seen = set()   # deduplicate repeated alerts for same IP+type

    def trigger(self, alert_type, pkt, message):
        key = (alert_type, pkt["src_ip"])
        if key in self._seen:
            return
        self._seen.add(key)

        self.alert_count += 1
        severity = SEVERITY_MAP.get(alert_type, "LOW")
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        color = COLORS.get(severity, "")
        reset = COLORS["RESET"]
        print(f"  {color}[{severity}]{reset} {ts} | {alert_type} | {message}")

        self.db.insert_alert({
            "timestamp":  ts,
            "alert_type": alert_type,
            "severity":   severity,
            "src_ip":     pkt["src_ip"],
            "dst_ip":     pkt["dst_ip"],
            "dst_port":   pkt["dst_port"],
            "protocol":   pkt["protocol"],
            "message":    message,
        })
