from scapy.all import rdpcap, IP, TCP, UDP
from collections import Counter
import json
from pathlib import Path


def analyze_pcap(file_path):
    packets = rdpcap(file_path)

    total_packets = len(packets)
    protocols = Counter()
    source_ips = Counter()
    destination_ips = Counter()
    destination_ports = Counter()

    packet_records = []

    for packet in packets:
        record = {}

        if IP in packet:
            src = packet[IP].src
            dst = packet[IP].dst

            source_ips[src] += 1
            destination_ips[dst] += 1

            record["source_ip"] = src
            record["destination_ip"] = dst

            if TCP in packet:
                protocols["TCP"] += 1
                destination_ports[packet[TCP].dport] += 1
                record["protocol"] = "TCP"
                record["destination_port"] = packet[TCP].dport

            elif UDP in packet:
                protocols["UDP"] += 1
                destination_ports[packet[UDP].dport] += 1
                record["protocol"] = "UDP"
                record["destination_port"] = packet[UDP].dport

            else:
                protocols["OTHER"] += 1
                record["protocol"] = "OTHER"

            packet_records.append(record)

    results = {
        "total_packets": total_packets,
        "protocol_distribution": dict(protocols),
        "top_source_ips": dict(source_ips.most_common(10)),
        "top_destination_ips": dict(destination_ips.most_common(10)),
        "destination_ports": dict(destination_ports.most_common(20)),
        "packet_records": packet_records
    }

    return results


if __name__ == "__main__":
    pcap_path = "samples/threatvision_demo.pcap"

    results = analyze_pcap(pcap_path)

    print("\n===== THREATVISION PACKET ANALYSIS =====")
    print("Total packets:", results["total_packets"])

    print("\nProtocol distribution:")
    for protocol, count in results["protocol_distribution"].items():
        print(f"{protocol}: {count}")

    print("\nTop source IPs:")
    for ip, count in results["top_source_ips"].items():
        print(f"{ip}: {count}")

    print("\nDestination ports:")
    for port, count in results["destination_ports"].items():
        print(f"Port {port}: {count}")

    Path("reports").mkdir(exist_ok=True)

    with open("reports/packet_analysis.json", "w") as file:
        json.dump(results, file, indent=4)

    print("\nReport saved: reports/packet_analysis.json")

