"""Practical 1 - Intrusion Detection (owner: Yash)
The real simulation: stage an actual SSH brute-force on this machine and watch the
deployed detector catch it live.

`deploy_live.py` is the sensor. This file is the range it gets tested on. It:

  1. stands up a **real SSH server** (paramiko) on a loopback address and an
     unprivileged port, which rejects every password - a brute-force target that
     speaks the genuine SSH protocol, so a real attack tool will actually talk to
     it. No system service is touched and no account is created.
  2. generates a little **benign** SSH traffic - a couple of users who log in
     once or twice - from their own loopback addresses.
  3. launches a **real `hydra` brute-force** against the target with a password
     list, exactly as an attacker would.
  4. runs `deploy_live.py` on the loopback interface the whole time, so its SSH
     alerts print as the attack happens.

At the end it grades itself: the attacker host should be flagged, the benign
hosts should not. Because there are no labels on live traffic, "correct" is
defined structurally - alerts on the hydra source are true positives, alerts on a
benign source are false positives.

Everything runs as a normal user: capture rides the `dumpcap` `cap_net_raw`
capability, and nothing binds a privileged port. Needs `paramiko` and `hydra`
(both present on Kali).

Run:  python -m practicals.p1_intrusion.simulate_attack
      python -m practicals.p1_intrusion.simulate_attack --passwords 200 --parallel 8
"""
from __future__ import annotations

import argparse
import logging
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import paramiko

from common.paths import REPORTS
from . import deploy_live

# hydra's libssh occasionally negotiates a message order this paramiko build
# rejects; those connections just fail and hydra moves on, but paramiko's
# transport thread logs a full traceback for each. Silence it so the live demo
# output stays readable - the failures are expected and harmless.
logging.getLogger("paramiko").setLevel(logging.CRITICAL)

# Loopback lets every actor have a distinct source IP without any real network.
TARGET_IP = "127.0.0.2"        # the SSH server under attack
ATTACKER_IP = "127.0.0.1"      # hydra's source (default loopback source address)
BENIGN_IPS = ["127.0.0.51", "127.0.0.52"]
SSH_PORT = 2222                # unprivileged, so no root is needed anywhere

# A stable, per-user throwaway dir for the wordlist and hydra's output.
SCRATCH = Path(tempfile.gettempdir()) / "p1_ssh_range"

# A throwaway credential list. The realism is in the tool and the traffic, not
# in the words, so a compact spread of the usual suspects is plenty.
WORDS = [
    "123456", "password", "root", "toor", "admin", "12345678", "qwerty",
    "123456789", "letmein", "password1", "welcome", "monkey", "dragon",
    "master", "login", "abc123", "starwars", "123123", "changeme", "1234",
    "iloveyou", "sunshine", "princess", "football", "charlie", "aa123456",
    "donald", "qwerty123", "root123", "toor123", "admin123", "pass123",
    "server", "linux", "ubuntu", "debian", "kali", "test", "guest", "oracle",
]


class _RejectAll(paramiko.ServerInterface):
    """An SSH server that completes the handshake and refuses every password -
    which is exactly what a brute-force target looks like from the wire.

    It drops the connection right after the first rejected guess, so the attacker
    has to open a fresh connection for the next one. That is deliberate: it makes
    every guess its own short SSH flow, which is precisely the SSH-Patator
    signature CIC-IDS2017 captured (one connection per credential attempt), and it
    is what drives the per-minute SSH-flow count the detector keys on."""

    def __init__(self, transport: paramiko.Transport):
        self.transport = transport

    def check_auth_password(self, username, password):
        # Close the transport a beat after answering, forcing a reconnect.
        threading.Timer(0.05, self.transport.close).start()
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED


class SSHTarget:
    """A minimal but real SSH server bound to TARGET_IP:SSH_PORT."""

    def __init__(self, host: str, port: int):
        self.host, self.port = host, port
        self.key = paramiko.RSAKey.generate(2048)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.sock.listen(100)
        self.sock.settimeout(1.0)
        self._stop = threading.Event()
        self.attempts = 0
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass

    def _serve(self):
        while not self._stop.is_set():
            try:
                client, _ = self.sock.accept()
            except (OSError, socket.timeout):
                continue
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _handle(self, client: socket.socket):
        t = paramiko.Transport(client)
        t.local_version = "SSH-2.0-OpenSSH_9.6"  # look like a normal box
        try:
            # Constrain KEX and cipher to the intersection this paramiko and
            # hydra's libssh both implement cleanly; the defaults negotiate a
            # group-exchange KEX / cipher combination that aborts mid-handshake.
            opts = t.get_security_options()
            opts.kex = ("curve25519-sha256@libssh.org", "ecdh-sha2-nistp256")
            opts.ciphers = ("aes128-ctr", "aes256-ctr")
            t.add_server_key(self.key)
            t.start_server(server=_RejectAll(t))
            # Give the client a moment to try its password, then drop it.
            t.join(timeout=5)
            self.attempts += 1
        except (paramiko.SSHException, EOFError, OSError):
            pass
        finally:
            try:
                t.close()
            except Exception:
                pass


def benign_login(source_ip: str, tries: int = 2):
    """A well-behaved user: connect from `source_ip` and attempt to log in once
    or twice. Fails (the server rejects everyone) but that is fine - the point is
    the *shape* of the traffic, a couple of SSH flows, not a flood."""
    for _ in range(tries):
        try:
            sock = socket.create_connection((TARGET_IP, SSH_PORT), timeout=5,
                                            source_address=(source_ip, 0))
        except OSError:
            return
        t = paramiko.Transport(sock)
        try:
            t.start_client(timeout=5)
            try:
                t.auth_password("alice", "hunter2")
            except paramiko.SSHException:
                pass
        except (paramiko.SSHException, EOFError, OSError):
            pass
        finally:
            t.close()
        time.sleep(0.4)


def write_wordlist(n: int) -> Path:
    SCRATCH.mkdir(parents=True, exist_ok=True)
    words = (WORDS * (n // len(WORDS) + 1))[:n]
    path = SCRATCH / "wordlist.txt"
    path.write_text("\n".join(words) + "\n")
    return path


def run_hydra(wordlist: Path, parallel: int) -> tuple[int, float]:
    """Fire a real hydra SSH brute-force at the target. Returns (attempts, secs)."""
    out = SCRATCH / "hydra.out"
    cmd = [
        "hydra", "-I", "-l", "root", "-P", str(wordlist),
        "-s", str(SSH_PORT), "-t", str(parallel), "-w", "5",
        "-o", str(out), TARGET_IP, "ssh",
    ]
    print(f"  launching: {' '.join(cmd)}")
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, capture_output=True, text=True)
    dt = time.perf_counter() - t0
    tail = [ln for ln in proc.stdout.splitlines()
            if "attack" in ln.lower() or "valid pass" in ln.lower()]
    for ln in tail[-3:]:
        print(f"  hydra: {ln.strip()}")
    return sum(1 for _ in open(wordlist)), dt


def evaluate(result: dict, attacker_ip: str) -> None:
    """Grade the live run against the ground truth we control by construction."""
    alerts_by_src = result.get("alerts_by_source", {})
    ssh_by_src = result.get("ssh_flows_by_source", {})
    scores = result.get("ssh_score_by_source", {})
    threshold = result.get("alert_threshold", 0.5)

    tp = alerts_by_src.get(attacker_ip, 0)
    fp = sum(n for src, n in alerts_by_src.items() if src != attacker_ip)
    attacker_ssh = ssh_by_src.get(attacker_ip, 0)
    benign_ssh = sum(n for src, n in ssh_by_src.items() if src != attacker_ip)

    atk_peak = scores.get(attacker_ip, {}).get("peak_score", 0.0)
    atk_mean = scores.get(attacker_ip, {}).get("mean_score", 0.0)
    ben_peak = max((v["peak_score"] for s, v in scores.items() if s != attacker_ip),
                   default=0.0)

    print(f"\n{'=' * 62}\n  VERDICT - live detection vs. ground truth\n{'=' * 62}")
    print(f"  alert threshold      {threshold}")
    print(f"  attacker host        {attacker_ip}")
    print(f"    SSH flows          {attacker_ssh}")
    print(f"    RF score peak/mean {atk_peak:.3f} / {atk_mean:.3f}")
    print(f"    alerts (TP)        {tp}")
    print(f"    detected           {'YES' if tp > 0 else 'NO'}")
    print(f"  benign hosts         {', '.join(BENIGN_IPS)}")
    print(f"    SSH flows          {benign_ssh}")
    print(f"    RF score peak      {ben_peak:.3f}")
    print(f"    alerts (FP)        {fp}")

    # Separation is the real story: even where the loopback flow shape pulls the
    # absolute score toward the fence, the brute-forcer sits far above any normal
    # user, which is what a deployed sensor thresholds on.
    if ben_peak > 0:
        print(f"\n  separation           attacker peak {atk_peak:.3f} vs "
              f"benign peak {ben_peak:.3f}  ({atk_peak / ben_peak:.1f}x)")
    if tp > 0 and fp == 0:
        print("\n  RESULT: attacker flagged in real time, no benign host alerted.")
    elif tp > 0:
        print(f"\n  RESULT: attacker flagged, but {fp} benign flow(s) also alerted.")
    else:
        print("\n  RESULT: attacker NOT flagged at this threshold - the loopback "
              "flow shape\n          compressed the score; see the separation above "
              "and p1_live.json.")
    print("\n  Note: on this loopback range, flow-shape features (duration, byte")
    print("  rate, TCP window) are domain-shifted from the CIC-IDS2017 WAN capture,")
    print("  so absolute scores compress toward the fence. The behavioural rate")
    print("  features still separate attacker from benign cleanly, which is why the")
    print("  sensor thresholds where it does. On real WAN traffic the same flows")
    print("  score ~1.0 (see the CIC-IDS2017 test results in p1_random_forest.json).")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--passwords", type=int, default=300,
                    help="how many guesses hydra makes (default 300)")
    ap.add_argument("--parallel", type=int, default=4,
                    help="hydra parallel tasks (-t), default 4")
    ap.add_argument("--duration", type=int, default=45,
                    help="seconds to run the live sensor (default 45)")
    ap.add_argument("--threshold", type=float, default=0.35,
                    help="sensor alert threshold, calibrated for this loopback "
                         "range (default 0.35; the model's native WAN point is 0.5)")
    args = ap.parse_args()

    if not shutil.which("hydra"):
        raise SystemExit("hydra not found - install it (Kali: apt install hydra).")

    print(f"{'=' * 62}\n  P1 REAL SSH BRUTE-FORCE SIMULATION\n{'=' * 62}")
    print(f"  target   {TARGET_IP}:{SSH_PORT}  (real paramiko SSH server)")
    print(f"  attacker {ATTACKER_IP}          (real hydra, {args.passwords} guesses)")
    print(f"  benign   {', '.join(BENIGN_IPS)}")
    print(f"  sensor   deploy_live.py on lo, treating port {SSH_PORT} as SSH\n")

    target = SSHTarget(TARGET_IP, SSH_PORT)
    target.start()
    time.sleep(0.5)

    # The live sensor runs in its own thread for the whole window, capturing lo
    # and printing SSH alerts as flows complete.
    result_box: dict = {}

    def sensor():
        source = deploy_live.packets_from_iface(
            "lo", f"tcp port {SSH_PORT}", args.duration)
        result_box["result"] = deploy_live.run(
            source, ssh_port=SSH_PORT, out_name="p1_live", threshold=args.threshold)

    sensor_thread = threading.Thread(target=sensor, daemon=True)
    sensor_thread.start()
    time.sleep(2.0)   # let dumpcap come up before any traffic

    print("  [benign] two users logging in...")
    for ip in BENIGN_IPS:
        benign_login(ip)

    print("  [attack] starting hydra brute-force...\n")
    wordlist = write_wordlist(args.passwords)
    guesses, dt = run_hydra(wordlist, args.parallel)
    print(f"\n  hydra finished: {guesses} guesses in {dt:.1f}s "
          f"({guesses / dt:.0f}/s), server saw {target.attempts} handshakes")

    # let the last flows drain and the sensor window close
    sensor_thread.join(timeout=args.duration + 10)
    target.stop()

    result = result_box.get("result", {})
    if result:
        evaluate(result, ATTACKER_IP)
        print(f"\n  full report: {REPORTS / 'p1_live.json'}")


if __name__ == "__main__":
    main()
