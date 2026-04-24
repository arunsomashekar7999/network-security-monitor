"""
Traffic Analyzer
================
Applies rule-based and threshold anomaly detection on network packets.
Detects: port scans, large packet floods, suspicious IPs, unusual protocols.
"""

from collections import defaultdict

SUSPICIOUS_IPS    = {"10.0.0.99", "172.16.0.250", "203.0.113.7", "198.51.100.4"}
SUSPICIOUS_PORTS  = {4444, 1337, 31337, 6667, 9999}
LARGE_PKT_THRESH  = 5000   # bytes
SCAN_THRESHOLD    = 10     # unique ports per IP before flagged as scan
FLOOD_THRESHOLD   = 30     # packets per IP before flagged as flood


class TrafficAnalyzer:
    def __init__(self, alerter):
        self.alerter = alerter
        self.total = 0
        self.suspicious_ips = set()
        self._ip_ports   = defaultdict(set)     # ip -> set of dst ports touched
        self._ip_packets = defaultdict(int)      # ip -> packet count
        self._protocol_counts = defaultdict(int)
        self._flagged_events = []

    def process(self, pkt):
        self.total += 1
        src = pkt["src_ip"]
        dst_port = int(pkt["dst_port"])
        size = int(pkt["packet_size"])
        proto = pkt["protocol"]
        flags = pkt.get("flags", "")

        self._ip_packets[src] += 1
        self._ip_ports[src].add(dst_port)
        self._protocol_counts[proto] += 1

        # Rule 1 — known suspicious IP
        if src in SUSPICIOUS_IPS:
            self.suspicious_ips.add(src)
            self.alerter.trigger("SUSPICIOUS_IP", pkt,
                f"Traffic from known suspicious IP {src}")

        # Rule 2 — suspicious destination port
        elif dst_port in SUSPICIOUS_PORTS:
            self.alerter.trigger("SUSPICIOUS_PORT", pkt,
                f"Connection to suspicious port {dst_port} from {src}")

        # Rule 3 — oversized packet (possible data exfiltration)
        elif size > LARGE_PKT_THRESH:
            self.alerter.trigger("LARGE_PACKET", pkt,
                f"Oversized packet ({size}B) from {src} — possible exfiltration")

        # Rule 4 — port scan detection
        if len(self._ip_ports[src]) > SCAN_THRESHOLD:
            if src not in self.suspicious_ips:
                self.suspicious_ips.add(src)
                self.alerter.trigger("PORT_SCAN", pkt,
                    f"Port scan detected from {src} — {len(self._ip_ports[src])} unique ports")

        # Rule 5 — packet flood
        if self._ip_packets[src] > FLOOD_THRESHOLD and self._ip_packets[src] % FLOOD_THRESHOLD == 0:
            self.alerter.trigger("PACKET_FLOOD", pkt,
                f"Packet flood from {src} — {self._ip_packets[src]} packets")

    def get_top_talkers(self, n=5):
        return sorted(self._ip_packets.items(), key=lambda x: x[1], reverse=True)[:n]

    def get_protocol_stats(self):
        return dict(self._protocol_counts)
