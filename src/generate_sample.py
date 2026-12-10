from scapy.all import IP, TCP, UDP, DNS, DNSQR, Ether, wrpcap
from datetime import datetime
import random

packets = []

source = "192.168.56.10"
target = "192.168.56.20"

# Normal web traffic
for port in [80, 443, 8080]:
    packets.append(
        Ether() / IP(src=source, dst=target) /
        TCP(sport=random.randint(40000, 60000), dport=port, flags="S")
    )

# Normal DNS-like traffic
packets.append(
    Ether() / IP(src=source, dst=target) /
    UDP(sport=53000, dport=53) /
    DNS(rd=1, qd=DNSQR(qname="example.com"))
)

# Simulated port-scan pattern: many destination ports
for port in range(20, 41):
    packets.append(
        Ether() / IP(src="192.168.56.30", dst=target) /
        TCP(sport=random.randint(40000, 60000), dport=port, flags="S")
    )

wrpcap("samples/threatvision_demo.pcap", packets)

print(f"Created PCAP with {len(packets)} packets.")
print("Saved to samples/threatvision_demo.pcap")
