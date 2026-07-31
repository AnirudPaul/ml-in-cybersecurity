"""Run every practical end to end.

    python run_all.py           # all four practicals, prepare + train
    python run_all.py p1 p4     # only those
    python run_all.py --skip-prepare   # retrain from cached features

Feature extraction is the slow part (the CERT HTTP log alone is 14.5 GB), so
once artifacts/features/ is populated, use --skip-prepare.
"""
from __future__ import annotations

import subprocess
import sys
import time

STEPS = {
    "p1": [("prepare", "practicals.p1_intrusion.prepare"),
           ("train", "practicals.p1_intrusion.train"),
           # The brief's third workflow step: run the detector against traffic
           # as it arrives, with past-only features.
           ("analyse", "practicals.p1_intrusion.detect_stream")],
    "p2": [("prepare", "practicals.p2_anomaly.prepare"),
           ("train", "practicals.p2_anomaly.train")],
    "p3": [("prepare", "practicals.p3_malware.prepare"),
           ("train", "practicals.p3_malware.train"),
           ("train", "practicals.p3_malware.train_deep"),
           # The two named challenges from the Hybrid-Approach slide.
           ("analyse", "practicals.p3_malware.online"),
           ("analyse", "practicals.p3_malware.adversarial")],
    "p4": [("prepare", "practicals.p4_insider.prepare"),
           ("train", "practicals.p4_insider.train")],
}


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    skip_prepare = "--skip-prepare" in sys.argv
    targets = args or list(STEPS)

    failed = []
    for pid in targets:
        if pid not in STEPS:
            print(f"unknown practical: {pid}")
            return 2
        for kind, module in STEPS[pid]:
            if skip_prepare and kind == "prepare":
                continue
            print(f"\n{'=' * 70}\n  {pid} :: {module}\n{'=' * 70}")
            t0 = time.time()
            rc = subprocess.call([sys.executable, "-m", module])
            dt = time.time() - t0
            if rc != 0:
                print(f"  FAILED ({rc}) after {dt:.0f}s")
                failed.append(module)
                break
            print(f"  done in {dt:.0f}s")

    if failed:
        print(f"\n{len(failed)} step(s) failed: {', '.join(failed)}")
        return 1
    print("\nAll requested practicals completed.")
    print("Launch the dashboard with:  python dashboard/app.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
