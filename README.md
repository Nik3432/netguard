# NetGuard: Network Traffic Anomaly Detection (Python + Linux)

## Architecture
packets (live or pcap) -> 5 s windows -> features per source IP -> rules + Isolation Forest -> console and alerts.jsonl

| File | Role |
|---|---|
| netguard.py | command line, capture, windowing |
| features.py | feature extraction |
| detector.py | rules and ML model |
| simulate.py | test traffic generator |

## Setup (Ubuntu/Debian)
    sudo apt install python3-venv tcpdump
    python3 -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt

## Demo (no root needed)
    python simulate.py
    python netguard.py train --pcap normal.pcap
    python netguard.py detect --pcap attack.pcap

## Live use (only on networks you own or have permission to monitor)
    ip link                      # find your interface
    sudo .venv/bin/python netguard.py train --iface eth0 --duration 600 --model live.joblib
    sudo .venv/bin/python netguard.py detect --iface eth0 --model live.joblib

Train on live traffic before live detection. The demo model only knows simulated traffic.

## Limitations
IPv4 only; thresholds need tuning; fixed windows can split an attack in two;
the model treats whatever it was trained on as normal.

## Ideas to extend
Web dashboard, email/Telegram alerts, systemd service, IPv6, evaluation on
the CIC-IDS2017 dataset (precision, recall, F1).
