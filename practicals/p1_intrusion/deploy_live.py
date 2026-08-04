"""Practical 1 - Intrusion Detection (owner: Yash)
The deployment step, for real: flag suspicious SSH connections **on live traffic**.

`detect_stream.py` already answered "does the model survive deployment?" - but it
replayed the CIC-IDS2017 parquet, so the packets were still the ones the model was
built from. This module closes the last gap in the brief's third workflow step. It
takes packets **off the wire** (or off a `.pcap` this machine captured), rebuilds
them into flows with `flowmeter.py`, computes the same trailing-window rate
features `detect_stream.py` uses, feeds the **deployed** Random Forest, and raises
an SSH alert the moment a host starts behaving like a brute-forcer.

Nothing in here is a replay of the training data: the flows are assembled live
from real TCP packets that were never in CIC-IDS2017.

Two things make it runnable by a normal user with no root:

  * packets arrive from a `dumpcap` pipe. `dumpcap` ships with `cap_net_raw`
    set, and the user is in the `wireshark` group, so capture needs no sudo.
  * the SSH port is a flag, not the literal 22. The model never sees the port
    number (`Destination Port` is a dropped leak column); it only sees the
    *is-this-SSH* rate features we derive. So the demo can run its SSH service on
    an unprivileged port and tell the detector to treat it as SSH.

Run against a live interface:
    python -m practicals.p1_intrusion.deploy_live --iface lo --duration 30
Run against a captured file:
    python -m practicals.p1_intrusion.deploy_live --pcap capture.pcap --ssh-port 2222
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from collections import defaultdict

import joblib
import numpy as np

from scapy.layers.inet import IP, TCP
from scapy.utils import PcapReader

from common.paths import MODELS, REPORTS
from .detect_stream import RATE_COLS, WINDOW_SECONDS, TrailingWindow
from .flowmeter import US, FlowMeter

MODEL = MODELS / "p1_random_forest.joblib"
DEFAULT_SSH_PORT = 22
# How often to sweep idle flows out of the assembler while a capture is running.
IDLE_SWEEP_SECONDS = 5


# --------------------------------------------------------------------------- #
# Packet sources
# --------------------------------------------------------------------------- #
def packets_from_iface(iface: str, bpf: str, duration: int | None):
    """Live capture via a dumpcap pipe. `-P` forces classic pcap so the loopback
    link type decodes cleanly to Ether/IP/TCP; `-q` silences its own chatter."""
    cmd = ["dumpcap", "-i", iface, "-q", "-P", "-w", "-"]
    if duration:
        cmd += ["-a", f"duration:{duration}"]
    if bpf:
        cmd += ["-f", bpf]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            bufsize=0)
    try:
        reader = PcapReader(proc.stdout)
        for pkt in reader:
            yield pkt
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()


def packets_from_pcap(path: str):
    with PcapReader(path) as reader:
        for pkt in reader:
            yield pkt


# --------------------------------------------------------------------------- #
# The detector
# --------------------------------------------------------------------------- #
class LiveDetector:
    """Turns completed flows into scored predictions and SSH alerts.

    Kept as a class so the per-flow state (the assembler, the trailing window,
    the running tallies) lives in one place and the packet loop stays readable.
    """

    def __init__(self, model, feat_names: list[str], ssh_port: int, quiet: bool,
                 threshold: float = 0.5):
        self.model = model
        self.feat_names = feat_names
        self.ssh_port = ssh_port
        self.quiet = quiet
        self.threshold = threshold
        self.win = TrailingWindow()
        self.rate_names = [c for c in RATE_COLS if c in feat_names]

        self.flows_scored = 0
        self.ssh_flows = 0
        self.alerts: list[dict] = []
        # per-source book-keeping so the caller can judge precision without labels
        self.flows_by_src: dict[str, int] = defaultdict(int)
        self.ssh_flows_by_src: dict[str, int] = defaultdict(int)
        self.alerts_by_src: dict[str, int] = defaultdict(int)
        # Track the score distribution per SSH source. On a network whose flow
        # shape differs from the CIC-IDS2017 training capture, the *absolute*
        # score can shift, but the separation between a brute-forcer and a normal
        # user stays large - so we keep the peak and mean per source, which is
        # what actually tells the two apart.
        self.ssh_score_max: dict[str, float] = defaultdict(float)
        self.ssh_score_sum: dict[str, float] = defaultdict(float)

    def _vector(self, raw: dict, rate: dict) -> np.ndarray:
        """Assemble the model's exact feature order from the raw flow stats and
        the trailing-window rate features; anything the live path can't produce
        falls to 0, which is how prepare.py fills missing values too."""
        row = np.zeros(len(self.feat_names), dtype=np.float32)
        for i, name in enumerate(self.feat_names):
            if name in raw:
                row[i] = raw[name]
            elif name in rate:
                row[i] = rate[name]
        return row

    def on_flow(self, flow) -> None:
        raw = flow.features()

        # Rate features are a property of the source host over the last 60 s.
        # Score against what was known BEFORE this flow, then fold it in - the
        # same past-only discipline as detect_stream.py.
        ts_s = flow.first_ts_us / US
        is_ssh = flow.dport == self.ssh_port
        live_rates = self.win.features(ts_s, flow.src, flow.dst)
        self.win.add(ts_s, flow.src, flow.dst, flow.dport,
                     (flow.last_ts_us - flow.first_ts_us) / US, is_ssh)

        row = self._vector(raw, live_rates).reshape(1, -1)
        proba = float(self.model.predict_proba(row)[0, 1])
        pred = int(proba >= self.threshold)

        self.flows_scored += 1
        self.flows_by_src[flow.src] += 1
        if is_ssh:
            self.ssh_flows += 1
            self.ssh_flows_by_src[flow.src] += 1
            self.ssh_score_max[flow.src] = max(self.ssh_score_max[flow.src], proba)
            self.ssh_score_sum[flow.src] += proba

        if pred == 1 and is_ssh:
            alert = {
                "time": time.strftime("%H:%M:%S", time.localtime(ts_s)),
                "source": flow.src,
                "target": f"{flow.dst}:{flow.dport}",
                "score": round(proba, 4),
                "ssh_flows_last_60s": round(live_rates.get("src_ssh_per_min", 0.0), 1),
                "target_concentration": round(live_rates.get("src_target_concentration", 0.0), 3),
            }
            self.alerts.append(alert)
            self.alerts_by_src[flow.src] += 1
            if not self.quiet:
                print(f"  \033[91m[ALERT {alert['time']}]\033[0m SSH brute-force "
                      f"from {alert['source']} -> {alert['target']}  "
                      f"p={alert['score']:.3f}  "
                      f"({alert['ssh_flows_last_60s']:.0f} SSH flows / last 60s)")


def _tcp_fields(pkt):
    """Pull the values flowmeter needs from a scapy packet, or None if not TCP."""
    ip = pkt.getlayer(IP)
    tcp = pkt.getlayer(TCP)
    if ip is None or tcp is None:
        return None
    ihl = (ip.ihl or 5) * 4
    dataofs = (tcp.dataofs or 5) * 4
    payload = len(tcp.payload) if tcp.payload else 0
    return {
        "ts_us": int(pkt.time * US),
        "src": ip.src, "sport": int(tcp.sport),
        "dst": ip.dst, "dport": int(tcp.dport),
        "payload": payload,
        "hdr": ihl + dataofs,
        "flags": int(tcp.flags),
        "window": int(tcp.window),
    }


def run(source, ssh_port: int = DEFAULT_SSH_PORT, limit: int | None = None,
        quiet: bool = False, out_name: str = "p1_live",
        threshold: float = 0.5) -> dict:
    bundle = joblib.load(MODEL)
    det = LiveDetector(bundle["model"], bundle["features"], ssh_port, quiet, threshold)
    fm = FlowMeter()

    if not quiet:
        print(f"live SSH intrusion detector - deployed Random Forest "
              f"({len(bundle['features'])} features)")
        print(f"treating port {ssh_port} as SSH; trailing window {WINDOW_SECONDS}s\n")

    packets = 0
    last_sweep_us = 0
    t0 = time.perf_counter()
    last_ts_us = 0

    for pkt in source:
        fields = _tcp_fields(pkt)
        if fields is None:
            continue
        packets += 1
        last_ts_us = fields["ts_us"]
        for flow in fm.push(fields["ts_us"], fields["src"], fields["sport"],
                            fields["dst"], fields["dport"], fields["payload"],
                            fields["hdr"], fields["flags"], fields["window"]):
            det.on_flow(flow)

        # periodic idle sweep, keyed off capture time not wall time
        if last_ts_us - last_sweep_us > IDLE_SWEEP_SECONDS * US:
            last_sweep_us = last_ts_us
            for flow in fm.flush_idle(last_ts_us):
                det.on_flow(flow)

        if limit and packets >= limit:
            break

    # flush whatever is still open at end of capture
    for flow in fm.flush_all(last_ts_us or int(time.time() * US)):
        det.on_flow(flow)

    elapsed = time.perf_counter() - t0
    result = _summarise(det, packets, elapsed, ssh_port, quiet)
    (REPORTS / f"{out_name}.json").write_text(json.dumps(result, indent=2))
    if not quiet:
        print(f"\nwrote {REPORTS / (out_name + '.json')}")
    return result


def _summarise(det: LiveDetector, packets: int, elapsed: float,
               ssh_port: int, quiet: bool) -> dict:
    top_alerting = sorted(det.alerts_by_src.items(), key=lambda kv: -kv[1])
    score_by_src = {
        src: {
            "ssh_flows": det.ssh_flows_by_src[src],
            "peak_score": round(det.ssh_score_max[src], 4),
            "mean_score": round(det.ssh_score_sum[src] / det.ssh_flows_by_src[src], 4),
        }
        for src in det.ssh_flows_by_src
    }
    result = {
        "mode": "live capture, flows assembled from raw packets, deployed RF",
        "ssh_port": ssh_port,
        "alert_threshold": det.threshold,
        "packets_processed": packets,
        "flows_scored": det.flows_scored,
        "ssh_flows": det.ssh_flows,
        "alerts": len(det.alerts),
        "wall_time_seconds": round(elapsed, 2),
        "flows_per_sec": round(det.flows_scored / elapsed, 1) if elapsed else 0.0,
        "distinct_alerting_sources": len(det.alerts_by_src),
        "alerts_by_source": dict(top_alerting),
        "flows_by_source": dict(det.flows_by_src),
        "ssh_flows_by_source": dict(det.ssh_flows_by_src),
        "ssh_score_by_source": score_by_src,
        "first_alerts": det.alerts[:15],
    }
    if not quiet:
        print(f"\n{'=' * 60}\n  LIVE DETECTION SUMMARY\n{'=' * 60}")
        print(f"  packets processed   {packets:,}")
        print(f"  flows scored        {det.flows_scored:,}")
        print(f"  SSH flows           {det.ssh_flows:,}")
        print(f"  SSH alerts raised   {len(det.alerts):,}")
        print(f"  alerting sources    {len(det.alerts_by_src)}")
        for src, n in top_alerting[:5]:
            seen = det.ssh_flows_by_src.get(src, 0)
            print(f"    {src:<16} {n:>4} alerts over {seen} SSH flows")
    return result


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--iface", help="live interface to sniff (e.g. lo, eth0)")
    src.add_argument("--pcap", help="a captured .pcap/.pcapng file to score")
    ap.add_argument("--ssh-port", type=int, default=DEFAULT_SSH_PORT,
                    help="port to treat as SSH (default 22)")
    ap.add_argument("--duration", type=int, default=None,
                    help="live capture: stop after N seconds")
    ap.add_argument("--bpf", default="tcp", help="capture filter (default 'tcp')")
    ap.add_argument("--limit", type=int, default=None, help="stop after N packets")
    ap.add_argument("--quiet", action="store_true", help="suppress per-alert lines")
    ap.add_argument("--threshold", type=float, default=0.5,
                    help="RF score at/above which an SSH flow is flagged (default 0.5)")
    ap.add_argument("--out", default="p1_live", help="report basename in artifacts/reports")
    args = ap.parse_args()

    if args.iface:
        source = packets_from_iface(args.iface, args.bpf, args.duration)
    else:
        source = packets_from_pcap(args.pcap)

    try:
        run(source, ssh_port=args.ssh_port, limit=args.limit,
            quiet=args.quiet, out_name=args.out, threshold=args.threshold)
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)


if __name__ == "__main__":
    main()
