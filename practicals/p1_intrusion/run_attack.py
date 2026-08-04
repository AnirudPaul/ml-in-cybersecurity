"""Practical 1 - Intrusion Detection (owner: Yash)
Terminal 1: the ATTACK. Start `run_sensor.py` in the other terminal FIRST, then
run this.

This stands up a **real** paramiko SSH server on a loopback address and an
unprivileged port, generates a little benign SSH traffic from a couple of other
loopback hosts, and then fires a **real hydra** brute-force at the target - the
exact same range `simulate_attack.py` builds, but decoupled from the sensor so the
two run in separate terminals. Nothing here binds a privileged port or touches a
system service, so it needs no root.

The sensor watching `lo` sees every one of these flows off the wire and should
raise SSH alerts on the hydra source (127.0.0.1) while leaving the benign hosts
alone.

Two-terminal demo:
    # terminal 2 - start the sensor first
    python -m practicals.p1_intrusion.run_sensor --duration 120
    # terminal 1 (this one) - then fire the attack
    python -m practicals.p1_intrusion.run_attack --passwords 300 --parallel 4

The all-in-one version that also runs the sensor itself is
`simulate_attack.py`; this file is just its attack half.
"""
from __future__ import annotations

import argparse
import shutil
import time

from .simulate_attack import (
    ATTACKER_IP, BENIGN_IPS, SSH_PORT, TARGET_IP,
    SSHTarget, benign_login, run_hydra, write_wordlist,
)


def main() -> None:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--passwords", type=int, default=300,
                    help="how many guesses hydra makes (default 300)")
    ap.add_argument("--parallel", type=int, default=4,
                    help="hydra parallel tasks (-t), default 4")
    ap.add_argument("--no-benign", action="store_true",
                    help="skip the benign logins, only run the brute-force")
    ap.add_argument("--linger", type=int, default=3,
                    help="seconds to keep the target up after hydra finishes, so "
                         "the last flows drain to the sensor (default 3)")
    args = ap.parse_args()

    if not shutil.which("hydra"):
        raise SystemExit("hydra not found - install it (Kali: apt install hydra).")

    print("=" * 62)
    print("  P1 ATTACK RANGE  (real SSH victim + real hydra brute-force)")
    print("=" * 62)
    print(f"  target    {TARGET_IP}:{SSH_PORT}  (real paramiko SSH server)")
    print(f"  attacker  {ATTACKER_IP}          (real hydra, {args.passwords} guesses)")
    print(f"  benign    {'(skipped)' if args.no_benign else ', '.join(BENIGN_IPS)}")
    print(f"  make sure run_sensor is already capturing lo:2222 in terminal 2\n")

    target = SSHTarget(TARGET_IP, SSH_PORT)
    target.start()
    time.sleep(0.5)

    try:
        if not args.no_benign:
            print("  [benign] two users logging in...")
            for ip in BENIGN_IPS:
                benign_login(ip)

        print("  [attack] starting hydra brute-force...\n")
        wordlist = write_wordlist(args.passwords)
        guesses, dt = run_hydra(wordlist, args.parallel)
        print(f"\n  hydra finished: {guesses} guesses in {dt:.1f}s "
              f"({guesses / dt:.0f}/s), server saw {target.attempts} handshakes")

        # let the last flows drain to the sensor before tearing the target down
        time.sleep(max(0, args.linger))
    except KeyboardInterrupt:
        print("\ninterrupted")
    finally:
        target.stop()

    print("\n  attack done. Check the sensor terminal for alerts, and "
          "artifacts/reports/p1_live.json for the graded summary.")


if __name__ == "__main__":
    main()
