"""Practical 2 - Anomaly Identification (owner: Liza)
Orchestrator: run the whole P2 pipeline end to end.

The work lives in four focused modules, each runnable on its own:

    prepare.py        raw CIC-Bell-DNS-EXF-2021 CSVs -> three feature views
    preprocess.py     benign-only split, quantile scaling, alert-budget threshold
    train_iforest.py  Isolation Forest   (+ the brief's-features ablation)
    train_ocsvm.py    One-Class SVM      (+ optional nu sweep)
    evaluate.py       rescore all six detectors, budget sweep, p2_summary.json

This file runs the last four in order, which is what `run_all.py p2` expects.

Run:  python -m practicals.p2_anomaly.train
      python -m practicals.p2_anomaly.train --view windowed
"""
from __future__ import annotations

import argparse

from . import evaluate, preprocess, train_iforest, train_ocsvm


def main() -> None:
    ap = argparse.ArgumentParser(description="P2 pipeline")
    ap.add_argument("--view", choices=preprocess.VIEWS, default=None,
                    help="restrict to a single feature view")
    ap.add_argument("--skip-ocsvm", action="store_true",
                    help="Isolation Forest only (the SVM is the slow one)")
    args = ap.parse_args()

    views = [args.view] if args.view else list(preprocess.VIEWS)

    print("=" * 62)
    print("  STEP 1  preprocessing - benign-only split + alert budget")
    print("=" * 62)
    preprocess.main()

    print("\n" + "=" * 62)
    print("  STEP 2  Isolation Forest")
    print("=" * 62)
    train_iforest.run(views)

    if not args.skip_ocsvm:
        print("\n" + "=" * 62)
        print("  STEP 3  One-Class SVM")
        print("=" * 62)
        train_ocsvm.run(views)

    print("\n" + "=" * 62)
    print("  STEP 4  evaluation")
    print("=" * 62)
    evaluate.run()

    print("\nP2 complete.")


if __name__ == "__main__":
    main()
