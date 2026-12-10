import json
from pathlib import Path
from datetime import datetime, timezone
from html import escape

REPORTS = Path("reports")


def load_json(filename):
    with open(REPORTS / filename) as file:
        return json.load(file)


def generate_report():
    packets = load_json("packet_analysis.json")
    alerts = load_json("threat_alerts.json")
    ml_data = load_json("ml_anomalies.json")

    protocol_rows = "".join(
        f"<tr><td>{escape(str(protocol))}</td><td>{count}</td></tr>"
        for protocol, count in packets["protocol_distribution"].items()
    )

    alert_rows = ""

    for alert in alerts:
        alert_rows += f"""
        <tr>
            <td>{escape(alert['alert'])}</td>
            <td>{escape(alert['source_ip'])}</td>
            <td>{escape(alert['target_ip'])}</td>
            <td>{alert['unique_ports_contacted']}</td>
            <td>{alert['risk_score']}/100</td>
            <td>{escape(alert['severity'])}</td>
        </tr>
        """

    if not alert_rows:
        alert_rows = "<tr><td colspan='6'>No rule-based alerts</td></tr>"

    ml_rows = ""

    for item in ml_data.get("results", []):
        ml_rows += f"""
        <tr>
            <td>{escape(item['source_ip'])}</td>
            <td>{item['packet_count']}</td>
            <td>{item['unique_ports']}</td>
            <td>{escape(item['classification'])}</td>
            <td>{item['anomaly_score']}</td>
        </tr>
        """

    report = f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>ThreatVision Investigation Report</title>
        <style>
            body {{
                font-family: Arial, sans-serif;
                background: #101827;
                color: #edf2f7;
                margin: 35px;
            }}
            h1, h2 {{ color: #54d6a0; }}
            .card {{
                background: #1d293b;
                padding: 20px;
                margin: 15px 0;
                border-radius: 10px;
            }}
            table {{
                width: 100%;
                border-collapse: collapse;
                margin-top: 12px;
            }}
            th, td {{
                border: 1px solid #46556b;
                padding: 10px;
                text-align: left;
            }}
            th {{ background: #26374d; }}
            img {{ max-width: 100%; margin: 12px 0; }}
            .warning {{ color: #ffbf69; }}
            footer {{ color: #aab7c7; margin-top: 30px; }}
        </style>
    </head>
    <body>
        <h1>ThreatVision</h1>
        <p>Network Threat Detection & Behavioural Anomaly Analysis</p>
        <p>Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}</p>

        <div class="card">
            <h2>Executive Summary</h2>
            <p>Total packets analysed: <strong>{packets['total_packets']}</strong></p>
            <p>Rule-based alerts: <strong>{len(alerts)}</strong></p>
            <p>ML entities analysed: <strong>{ml_data.get('entities_analyzed', 0)}</strong></p>
            <p class="warning">This report analyses a synthetic demonstration PCAP.
            Findings are not evidence of a real-world compromise.</p>
        </div>

        <div class="card">
            <h2>Protocol Distribution</h2>
            <table>
                <tr><th>Protocol</th><th>Packets</th></tr>
                {protocol_rows}
            </table>
            <img src="protocol_distribution.png" alt="Protocol distribution">
        </div>

        <div class="card">
            <h2>Rule-Based Threat Detection</h2>
            <table>
                <tr>
                    <th>Alert</th><th>Source</th><th>Target</th>
                    <th>Unique Ports</th><th>Risk Score</th><th>Severity</th>
                </tr>
                {alert_rows}
            </table>
            <img src="destination_ports.png" alt="Destination port distribution">
        </div>

        <div class="card">
            <h2>Machine Learning Anomaly Analysis</h2>
            <p>Algorithm: {escape(ml_data.get('algorithm', 'Not available'))}</p>
            <table>
                <tr>
                    <th>Source IP</th><th>Packets</th><th>Unique Ports</th>
                    <th>Classification</th><th>Anomaly Score</th>
                </tr>
                {ml_rows}
            </table>
        </div>

        <div class="card">
            <h2>Source IP Traffic</h2>
            <img src="source_ip_traffic.png" alt="Source IP traffic">
        </div>

        <footer>
            ThreatVision | Local PCAP Analysis | Synthetic Test Environment
        </footer>
    </body>
    </html>
    """

    output = REPORTS / "investigation_report.html"
    output.write_text(report, encoding="utf-8")
    print("Investigation report generated:", output)


if __name__ == "__main__":
    generate_report()

