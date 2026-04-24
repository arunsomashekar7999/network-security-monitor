"""
Incident Report Generator
=========================
Produces a styled HTML report summarising all detected security events.
"""

import os
from datetime import datetime


def generate_report(db, analyzer, alerter):
    os.makedirs("reports", exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = f"reports/incident_report_{ts}.html"

    alerts = db.get_alerts()
    counts = db.get_alert_counts_by_type()
    top_ips = db.get_top_ips()
    proto_stats = analyzer.get_protocol_stats()
    top_talkers = analyzer.get_top_talkers()

    severity_colors = {"CRITICAL": "#dc2626", "HIGH": "#d97706", "MEDIUM": "#2563eb", "LOW": "#16a34a"}

    rows = ""
    for a in alerts:
        color = severity_colors.get(a["severity"], "#6b7280")
        rows += f"""
        <tr>
          <td>{a['timestamp']}</td>
          <td><span style="color:{color};font-weight:bold">{a['severity']}</span></td>
          <td>{a['alert_type']}</td>
          <td>{a['src_ip']}</td>
          <td>{a['dst_ip']}:{a['dst_port']}</td>
          <td>{a['protocol']}</td>
          <td>{a['message']}</td>
        </tr>"""

    summary_rows = "".join(f"<tr><td>{k}</td><td>{v}</td></tr>" for k, v in counts.items())
    top_ip_rows  = "".join(f"<tr><td>{ip}</td><td>{cnt} alerts</td></tr>" for ip, cnt in top_ips)
    proto_rows   = "".join(f"<tr><td>{p}</td><td>{c}</td></tr>" for p, c in proto_stats.items())

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Security Incident Report — {ts}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: Arial, sans-serif; background: #f3f4f6; color: #111827; padding: 32px; }}
  h1 {{ font-size: 24px; margin-bottom: 4px; }}
  .meta {{ color: #6b7280; font-size: 13px; margin-bottom: 32px; }}
  .cards {{ display: flex; gap: 16px; margin-bottom: 32px; flex-wrap: wrap; }}
  .card {{ background: #fff; border-radius: 8px; padding: 20px 28px; flex: 1; min-width: 160px;
           box-shadow: 0 1px 3px rgba(0,0,0,.1); }}
  .card .num {{ font-size: 36px; font-weight: bold; color: #1f2937; }}
  .card .lbl {{ font-size: 13px; color: #6b7280; margin-top: 4px; }}
  h2 {{ font-size: 16px; font-weight: bold; margin-bottom: 12px; color: #1f2937; }}
  .section {{ background: #fff; border-radius: 8px; padding: 20px; margin-bottom: 24px;
              box-shadow: 0 1px 3px rgba(0,0,0,.1); }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th {{ text-align: left; padding: 8px 12px; background: #f9fafb; border-bottom: 1px solid #e5e7eb;
        color: #374151; font-weight: 600; }}
  td {{ padding: 8px 12px; border-bottom: 1px solid #f3f4f6; color: #374151; }}
  tr:last-child td {{ border-bottom: none; }}
  .footer {{ text-align: center; font-size: 12px; color: #9ca3af; margin-top: 32px; }}
</style>
</head>
<body>
<h1>🔒 Network Security Incident Report</h1>
<p class="meta">Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")} &nbsp;|&nbsp; Author: Arun S &nbsp;|&nbsp; github.com/arunsomashekar7</p>

<div class="cards">
  <div class="card"><div class="num">{analyzer.total}</div><div class="lbl">Packets Analysed</div></div>
  <div class="card"><div class="num" style="color:#dc2626">{alerter.alert_count}</div><div class="lbl">Alerts Triggered</div></div>
  <div class="card"><div class="num" style="color:#d97706">{len(analyzer.suspicious_ips)}</div><div class="lbl">Suspicious IPs</div></div>
  <div class="card"><div class="num">{len(proto_stats)}</div><div class="lbl">Protocols Detected</div></div>
</div>

<div class="section">
  <h2>Alert Summary by Type</h2>
  <table><tr><th>Alert Type</th><th>Count</th></tr>{summary_rows}</table>
</div>

<div class="section">
  <h2>Top Offending IPs</h2>
  <table><tr><th>IP Address</th><th>Alerts</th></tr>{top_ip_rows}</table>
</div>

<div class="section">
  <h2>Protocol Distribution</h2>
  <table><tr><th>Protocol</th><th>Packets</th></tr>{proto_rows}</table>
</div>

<div class="section">
  <h2>All Security Events</h2>
  <table>
    <tr><th>Timestamp</th><th>Severity</th><th>Type</th><th>Src IP</th><th>Dst</th><th>Protocol</th><th>Details</th></tr>
    {rows}
  </table>
</div>

<p class="footer">Network Security Monitor — Academic Project — Arun S, RNSIT Bengaluru</p>
</body></html>"""

    with open(path, "w") as f:
        f.write(html)
    return path
