"""
Sample network traffic log generator.
Produces realistic packet metadata with injected anomalies.
"""

import random
import time
from datetime import datetime, timedelta

NORMAL_IPS = [f"192.168.1.{i}" for i in range(1, 30)]
SUSPICIOUS_IPS = ["10.0.0.99", "172.16.0.250", "203.0.113.7", "198.51.100.4"]
PROTOCOLS = ["TCP", "UDP", "ICMP", "HTTP", "HTTPS", "DNS", "FTP"]
PORTS = [80, 443, 22, 21, 53, 3389, 8080, 445, 23, 3306]
SUSPICIOUS_PORTS = [4444, 1337, 31337, 6667, 9999]


def generate_sample_logs(count=500):
    logs = []
    base_time = datetime.now() - timedelta(hours=1)

    for i in range(count):
        ts = base_time + timedelta(seconds=i * 7)
        is_anomaly = random.random() < 0.12  # 12% anomaly rate

        src_ip = random.choice(SUSPICIOUS_IPS if is_anomaly else NORMAL_IPS)
        dst_ip = random.choice(NORMAL_IPS)
        proto = random.choice(PROTOCOLS)
        port = random.choice(SUSPICIOUS_PORTS if is_anomaly else PORTS)
        size = random.randint(40, 1500) if not is_anomaly else random.randint(1200, 65535)
        flags = random.choice(["SYN", "ACK", "FIN", "RST", "SYN-ACK", "PSH"])
        if is_anomaly:
            flags = random.choice(["SYN", "RST", "SYN", "SYN", "RST"])  # port scan pattern

        logs.append({
            "timestamp": ts.strftime("%Y-%m-%d %H:%M:%S"),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "protocol": proto,
            "src_port": random.randint(1024, 65535),
            "dst_port": port,
            "packet_size": size,
            "flags": flags,
            "is_anomaly": is_anomaly
        })

    return logs
