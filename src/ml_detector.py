from scapy.all import rdpcap, IP, TCP, UDP
from collections import defaultdict
from sklearn.ensemble import IsolationForest
import numpy as np
import json


def extract_features(pcap_path):
    packets = rdpcap(pcap_path)

    traffic = defaultdict(lambda: {
        "packet_count": 0,
        "tcp_count": 0,
        "udp_count": 0,
        "unique_ports": set(),
        "syn_count": 0,
        "total_bytes": 0
    })

    for packet in packets:
        if IP not in packet:
            continue

        src = packet[IP].src
        data = traffic[src]

        data["packet_count"] += 1
        data["total_bytes"] += len(packet)

        if TCP in packet:
            data["tcp_count"] += 1
            data["unique_ports"].add(packet[TCP].dport)

            if packet[TCP].flags & 0x02:
                data["syn_count"] += 1

        elif UDP in packet:
            data["udp_count"] += 1

    features = []

    for ip, data in traffic.items():
        features.append({
            "source_ip": ip,
            "packet_count": data["packet_count"],
            "tcp_count": data["tcp_count"],
            "udp_count": data["udp_count"],
            "unique_ports": len(data["unique_ports"]),
            "syn_count": data["syn_count"],
            "total_bytes": data["total_bytes"]
        })

    return features


def detect_anomalies(pcap_path):
    features = extract_features(pcap_path)

    if len(features) < 2:
        return {
            "message": "Insufficient source IPs for meaningful anomaly analysis.",
            "results": []
        }

    feature_matrix = np.array([
        [
            item["packet_count"],
            item["tcp_count"],
            item["udp_count"],
            item["unique_ports"],
            item["syn_count"],
            item["total_bytes"]
        ]
        for item in features
    ])

    model = IsolationForest(
        contamination=0.25,
        random_state=42
    )

    predictions = model.fit_predict(feature_matrix)
    scores = model.decision_function(feature_matrix)

    results = []

    for item, prediction, score in zip(features, predictions, scores):
        results.append({
            **item,
            "anomaly": bool(prediction == -1),
            "anomaly_score": round(float(score), 4),
            "classification": (
                "ANOMALY" if prediction == -1 else "NORMAL"
            )
        })

    return {
        "algorithm": "Isolation Forest",
        "entities_analyzed": len(results),
        "results": results
    }


if __name__ == "__main__":
    output = detect_anomalies("samples/threatvision_demo.pcap")

    print("\n===== THREATVISION ML ANOMALY ANALYSIS =====")
    print("Algorithm:", output.get("algorithm", "N/A"))
    print("Entities analyzed:", output.get("entities_analyzed", 0))

    for item in output.get("results", []):
        print(
            f"\nSource: {item['source_ip']}"
            f"\nPackets: {item['packet_count']}"
            f"\nUnique ports: {item['unique_ports']}"
            f"\nClassification: {item['classification']}"
            f"\nAnomaly score: {item['anomaly_score']}"
        )

    with open("reports/ml_anomalies.json", "w") as file:
        json.dump(output, file, indent=4)

    print("\nML report saved: reports/ml_anomalies.json")

