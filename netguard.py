#!/usr/bin/env python3
"""NetGuard: network traffic anomaly detector."""
import argparse
import json
import queue
import time
from datetime import datetime

import joblib
from scapy.all import AsyncSniffer, PcapReader

import detector
from features import Window


def pcap_windows(path, size):
    win, start = Window(), None
    with PcapReader(path) as reader:
        for pkt in reader:
            t = float(pkt.time)
            start = t if start is None else start
            if t - start >= size:
                yield start, win
                win, start = Window(), t
            win.add(pkt)
    if start is not None:
        yield start, win


def live_windows(iface, size):
    q = queue.Queue()
    sniffer = AsyncSniffer(iface=iface, prn=q.put, store=False, filter="ip")
    sniffer.start()
    try:
        while True:
            win, start = Window(), time.time()
            while (left := start + size - time.time()) > 0:
                try:
                    win.add(q.get(timeout=left))
                except queue.Empty:
                    break
            if not sniffer.thread.is_alive():
                raise SystemExit("Capture stopped. Check the interface and use sudo.")
            yield start, win
    finally:
        if sniffer.running:
            sniffer.stop()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=["train", "detect"])
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--pcap", help="read a capture file")
    src.add_argument("--iface", help="sniff live, e.g. eth0 (needs sudo)")
    p.add_argument("--window", type=float, default=5)
    p.add_argument("--duration", type=float, default=300, help="live training seconds")
    p.add_argument("--model", default="model.joblib")
    p.add_argument("--log", default="alerts.jsonl")
    a = p.parse_args()

    windows = (pcap_windows(a.pcap, a.window) if a.pcap
               else live_windows(a.iface, a.window))

    if a.mode == "train":
        rows, begin = [], time.time()
        for _, win in windows:
            rows += [r for _, r in win.rows()]
            if a.iface and time.time() - begin >= a.duration:
                break
        if len(rows) < 50:
            raise SystemExit(f"Only {len(rows)} samples; capture more normal traffic.")
        detector.train(rows, a.model)
        print(f"Trained on {len(rows)} samples -> {a.model}")
        return

    try:
        model = joblib.load(a.model)  # only load model files you created
    except FileNotFoundError:
        model = None
        print("No model found: using rules only.")

    total = 0
    try:
        with open(a.log, "a") as log:
            for start, win in windows:
                for alert in detector.detect(win, model):
                    alert["time"] = datetime.fromtimestamp(start).isoformat(timespec="seconds")
                    print("[ALERT]", json.dumps(alert))
                    log.write(json.dumps(alert) + "\n")
                    log.flush()
                    total += 1
    except KeyboardInterrupt:
        pass
    print(f"Done. {total} alert(s).")


if __name__ == "__main__":
    main()
