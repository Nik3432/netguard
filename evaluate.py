import random, json, joblib, numpy as np
from sklearn.ensemble import IsolationForest
from scapy.all import IP, TCP
import detector, simulate
from features import Window

ATT = {"Port scan": ("10.0.0.66",), "ICMP flood": ("10.0.0.77",), "Bulk upload": ("10.0.0.88",), "Slow port scan": ("10.0.0.99",)}
RULES = detector.RULES; SYN = detector.SYN_FLOOD

def windows(pk, t0):
    w = {}
    for p in pk:
        w.setdefault(int((float(p.time) - t0) // 5), Window()).add(p)
    return [w[k] for k in sorted(w)]

res = {}
for run in range(10):
    random.seed(100 + run)
    train_t = 1_700_000_000
    rows = [r for w in windows(simulate.normal(train_t, 300), train_t) for _, r in w.rows()]
    t = 1_700_001_000
    test = simulate.normal(t, 60) + simulate.attacks(t)
    for i in range(30):  # 3 new ports every 5 s: below the rule threshold
        test.append(simulate.packet(t + i * 2, "10.0.0.99", simulate.SERVER, TCP(dport=1000 + i, flags="S")))
    wins = windows(sorted(test, key=lambda p: p.time), t)
    X = np.log1p([detector.vector(r) for r in rows])
    for c in (0.005, 0.01, 0.05):
        m = IsolationForest(n_estimators=200, contamination=c, random_state=42).fit(X)
        for mode in ("Rules only", "ML only", "Hybrid"):
            detector.RULES = [] if mode == "ML only" else RULES
            detector.SYN_FLOOD = 10**9 if mode == "ML only" else SYN
            found = set(); tp = fp = benign = 0
            for w in wins:
                benign += sum(1 for ip, _ in w.rows() if ip.startswith("10.0.0.") and 2 <= int(ip.split(".")[-1]) <= 11)
                for a in detector.detect(w, None if mode == "Rules only" else m):
                    if a["type"] == "SYN_FLOOD": found.add("SYN flood"); tp += 1; continue
                    name = next((n for n, ips in ATT.items() if a["source"] in ips), None)
                    if name: found.add(name); tp += 1
                    else: fp += 1
            d = res.setdefault(f"{mode}|{c}", {"found": {}, "tp": 0, "fp": 0, "benign": 0})
            for n in found: d["found"][n] = d["found"].get(n, 0) + 1
            d["tp"] += tp; d["fp"] += fp; d["benign"] += benign
json.dump(res, open("results.json", "w"))
for k, v in res.items():
    print(k, v, "prec=%.3f far=%.4f" % (v["tp"] / max(v["tp"] + v["fp"], 1), v["fp"] / v["benign"]))
