from scapy.all import rdpcap, IP, TCP
from collections import defaultdict
import json


def detect_threats(pcap_path, port_scan_threshold=10):
    packets = rdpcap(pcap_path)

    source_target_ports = defaultdict(set)
    source_target_syn = defaultdict(int)

    for packet in packets:
        if IP in packet and TCP in packet:
            if packet[TCP].flags & 0x02:  # SYN flag
                source = packet[IP].src
                target = packet[IP].dst
                port = packet[TCP].dport

                source_target_ports[(source, target)].add(port)
                source_target_syn[(source, target)] += 1

    alerts = []

    for (source, target), ports in source_target_ports.items():
        unique_ports = len(ports)

        if unique_ports >= port_scan_threshold:
            risk_score = min(100, unique_ports * 5)

            alerts.append({
                "alert": "Possible TCP Port Scan",
                "source_ip": source,
                "target_ip": target,
                "unique_ports_contacted": unique_ports,
                "syn_packets": source_target_syn[(source, target)],
                "risk_score": risk_score,
                "severity": (
                    "HIGH" if risk_score >= 70
                    else "MEDIUM" if risk_score >= 40
                    else "LOW"
                ),
                "reason": (
                    f"Source contacted {unique_ports} distinct TCP destination "
                    f"ports on the same target."
                )
            })

    return alerts


if __name__ == "__main__":
    alerts = detect_threats("samples/threatvision_demo.pcap")

    print("\n===== THREATVISION THREAT DETECTION =====")

    if not alerts:
        print("No suspicious behaviour detected.")
    else:
        for alert in alerts:
            print("\nAlert:", alert["alert"])
            print("Source:", alert["source_ip"])
            print("Target:", alert["target_ip"])
            print("Unique ports:", alert["unique_ports_contacted"])
            print("Risk score:", alert["risk_score"], "/ 100")
            print("Severity:", alert["severity"])
            print("Reason:", alert["reason"])

    with open("reports/threat_alerts.json", "w") as file:
        json.dump(alerts, file, indent=4)

    print("\nThreat report saved: reports/threat_alerts.json")

