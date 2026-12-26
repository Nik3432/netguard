#!/usr/bin/env python3
"""Write normal.pcap and attack.pcap. Nothing is sent on the network."""
import random
from scapy.all import ICMP, IP, TCP, UDP, Ether, Raw, wrpcap

SERVER = "10.0.0.1"


def packet(t, src, dst, layer, size=0):
    p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst) / layer
    if size:
        p = p / Raw(b"x" * size)
    p.time = t
    return p


def normal(t0, seconds):
    out = []
    for w in range(0, seconds, 5):
        for h in range(2, 12):
            for _ in range(random.randint(20, 60)):
                t = t0 + w + random.random() * 5
                sport = random.randint(30000, 60000)
                r = random.random()
                if r < 0.1:
                    layer, size = TCP(sport=sport, dport=443, flags="S"), 0
                elif r < 0.85:
                    layer = TCP(sport=sport, dport=random.choice([80, 443]), flags="PA")
                    size = random.randint(50, 1200)
                else:
                    layer, size = UDP(sport=sport, dport=53), random.randint(30, 80)
                out.append(packet(t, f"10.0.0.{h}", SERVER, layer, size))
    return out


def attacks(t0):
    out = []
    for port in range(1, 201):   # port scan
        out.append(packet(t0 + 10 + port / 100, "10.0.0.66", SERVER, TCP(dport=port, flags="S")))
    for i in range(600):         # spoofed SYN flood
        out.append(packet(t0 + 20 + i / 300, f"172.16.{i % 250}.9", SERVER, TCP(dport=80, flags="S")))
    for i in range(300):         # ICMP flood
        out.append(packet(t0 + 30 + i / 100, "10.0.0.77", SERVER, ICMP()))
    for i in range(300):         # bulk upload: no rule covers it, tests the ML
        out.append(packet(t0 + 40 + i / 100, "10.0.0.88", "203.0.113.5",
                          TCP(dport=443, flags="PA"), 1400))
    return out


if __name__ == "__main__":
    random.seed(1)
    wrpcap("normal.pcap", sorted(normal(1_700_000_000, 300), key=lambda p: p.time))
    t = 1_700_001_000
    wrpcap("attack.pcap", sorted(normal(t, 60) + attacks(t), key=lambda p: p.time))
    print("Created normal.pcap and attack.pcap")
