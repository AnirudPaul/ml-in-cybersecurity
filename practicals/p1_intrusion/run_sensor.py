"""Practical 1 - Intrusion Detection (owner: Yash)
Terminal 2: the SENSOR. Run this first, leave it running, then launch the attack
in the other terminal with `run_attack.py`.

This is a thin, demo-friendly wrapper around `deploy_live.py`: same deployed
Random Forest, same live flow assembly off the wire, just with defaults tuned for
the loopback SSH range (`run_attack.py` uses port 2222 and the flow shape on `lo`
is domain-shifted from the CIC-IDS2017 WAN capture, so the alert threshold is
lower than the model's native 0.5 point). It captures for `--duration` seconds and
prints an SSH alert the instant a host starts brute-forcing.

Two-terminal demo:
    # terminal 2 (this one) - start the sensor first so dumpcap is up
    python -m practicals.p1_intrusion.run_sensor --duration 120
    # terminal 1 - then fire the attack
    python -m practicals.p1_intrusion.run_attack

Sniff a real interface instead of the loopback range:
    python -m practicals.p1_intrusion.run_sensor --iface wlan0 --ssh-port 22 \
        --threshold 0.5 --duration 60
"""
from __future__ import annotations

import argparse

from . import deploy_live


def main() -> None:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--iface", default="lo",
                    help="interface to sniff (default lo, the run_attack range)")
    ap.add_argument("--ssh-port", type=int, default=2222,
                    help="port to treat as SSH (default 2222, matches run_attack)")
    ap.add_argument("--duration", type=int, default=120,
                    help="capture window in seconds (default 120)")
    ap.add_argument("--threshold", type=float, default=0.35,
                    help="alert threshold, calibrated for the loopback range "
                         "(default 0.35; use 0.5 on real WAN traffic)")
    ap.add_argument("--bpf", default=None,
                    help="capture filter (default: 'tcp port <ssh-port>')")
    ap.add_argument("--out", default="p1_live",
                    help="report basename in artifacts/reports (default p1_live)")
    args = ap.parse_args()

    bpf = args.bpf if args.bpf is not None else f"tcp port {args.ssh_port}"

    print("=" * 62)
    print("  P1 LIVE SENSOR  (deployed Random Forest, real packets off the wire)")
    print("=" * 62)
    print(f"  interface  {args.iface}")
    print(f"  SSH port   {args.ssh_port}")
    print(f"  threshold  {args.threshold}")
    print(f"  window     {args.duration}s")
    print(f"  waiting for traffic - now launch run_attack in the other terminal\n")

    source = deploy_live.packets_from_iface(args.iface, bpf, args.duration)
    try:
        deploy_live.run(source, ssh_port=args.ssh_port, out_name=args.out,
                        threshold=args.threshold)
    except KeyboardInterrupt:
        print("\ninterrupted")


if __name__ == "__main__":
    main()
