"""Hybrid detection: threshold rules (known attacks) + Isolation Forest (unusual)."""
import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from features import FEATURES

# Counts per window (default 5 s). Tune these for your network.
RULES = [
    ("PORT_SCAN", "dst_ports", 20),
    ("HOST_SWEEP", "dst_ips", 30),
    ("ICMP_FLOOD", "icmp", 100),
    ("UDP_FLOOD", "udp", 500),
]
SYN_FLOOD = 100  # SYNs to one service, from any number of sources


def vector(row):
    return [row[f] for f in FEATURES]


def train(rows, path):
    X = np.log1p([vector(r) for r in rows])
    model = IsolationForest(n_estimators=200, contamination=0.01, random_state=42)
    joblib.dump(model.fit(X), path)


def detect(window, model=None):
    alerts = []
    for (ip, port), n in window.syn_to.items():
        if n >= SYN_FLOOD:
            alerts.append({"type": "SYN_FLOOD", "target": f"{ip}:{port}", "value": n})
    for ip, row in window.rows():
        hits = [{"type": name, "source": ip, "value": row[f]}
                for name, f, limit in RULES if row[f] >= limit]
        # ML only when no rule fired; skip tiny samples to cut noise
        if not hits and model is not None and row["packets"] >= 20:
            score = model.decision_function(np.log1p([vector(row)]))[0]
            if score < 0:
                hits.append({"type": "ML_ANOMALY", "source": ip,
                             "value": round(float(score), 3)})
        alerts.extend(hits)
    return alerts
