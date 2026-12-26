"""Turn packets into per-source-IP features over fixed time windows."""
from collections import Counter, defaultdict
from scapy.all import ICMP, IP, TCP, UDP

FEATURES = ["packets", "bytes", "avg_size", "dst_ips", "dst_ports",
            "syn", "syn_ratio", "udp", "icmp"]


class Window:
    def __init__(self):
        self.src = defaultdict(lambda: {"c": Counter(), "ips": set(), "ports": set()})
        self.syn_to = Counter()  # (dst_ip, dst_port) -> SYN count

    def add(self, pkt):
        if IP not in pkt:  # IPv4 only
            return
        ip = pkt[IP]
        s = self.src[ip.src]
        s["c"]["packets"] += 1
        s["c"]["bytes"] += len(pkt)
        s["ips"].add(ip.dst)
        if TCP in pkt:
            flags = pkt[TCP].flags
            if flags.S and not flags.A:  # new connection attempt
                s["c"]["syn"] += 1
                s["ports"].add(pkt[TCP].dport)
                self.syn_to[(ip.dst, pkt[TCP].dport)] += 1
        elif UDP in pkt:
            s["c"]["udp"] += 1
        elif ICMP in pkt:
            s["c"]["icmp"] += 1

    def rows(self):
        for ip, s in self.src.items():
            c = s["c"]
            yield ip, {
                "packets": c["packets"], "bytes": c["bytes"],
                "avg_size": c["bytes"] / c["packets"],
                "dst_ips": len(s["ips"]), "dst_ports": len(s["ports"]),
                "syn": c["syn"], "syn_ratio": c["syn"] / c["packets"],
                "udp": c["udp"], "icmp": c["icmp"],
            }
