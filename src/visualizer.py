import json
import matplotlib.pyplot as plt
from pathlib import Path

REPORT_DIR = Path("reports")
REPORT_DIR.mkdir(exist_ok=True)

# Load packet analysis results
with open(REPORT_DIR / "packet_analysis.json") as file:
    data = json.load(file)

# Chart 1: Protocol distribution
protocols = data["protocol_distribution"]

plt.figure(figsize=(8, 5))
plt.bar(protocols.keys(), protocols.values())
plt.title("ThreatVision - Protocol Distribution")
plt.xlabel("Protocol")
plt.ylabel("Packet Count")
plt.tight_layout()
plt.savefig(REPORT_DIR / "protocol_distribution.png")
plt.close()

# Chart 2: Source IP traffic
sources = data["top_source_ips"]

plt.figure(figsize=(9, 5))
plt.bar(sources.keys(), sources.values())
plt.title("ThreatVision - Source IP Traffic")
plt.xlabel("Source IP")
plt.ylabel("Packet Count")
plt.xticks(rotation=20)
plt.tight_layout()
plt.savefig(REPORT_DIR / "source_ip_traffic.png")
plt.close()

# Chart 3: Destination ports
ports = data["destination_ports"]

plt.figure(figsize=(10, 5))
plt.bar([str(port) for port in ports.keys()], ports.values())
plt.title("ThreatVision - Destination Port Distribution")
plt.xlabel("Destination Port")
plt.ylabel("Packet Count")
plt.tight_layout()
plt.savefig(REPORT_DIR / "destination_ports.png")
plt.close()

print("===== THREATVISION VISUALISATION =====")
print("Generated:")
print("1. reports/protocol_distribution.png")
print("2. reports/source_ip_traffic.png")
print("3. reports/destination_ports.png")
