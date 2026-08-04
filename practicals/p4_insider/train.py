"""Practical 4 - Insider Threat Detection (owner: Anirud)
Orchestrator: run the whole P4 pipeline end to end.

The work lives in five focused modules, each runnable on its own:

    prepare.py       16 GB of raw CERT r4.2 logs -> one row per user-day
    preprocess.py    chronological 60/10/30 split, baselines, imbalance strategies
    train_logreg.py  Logistic Regression - the deliverable
    train_rf.py      Random Forest - the accuracy ceiling, not the deliverable
    evaluate.py      score the untouched test window, budget curve, diagnostics

This file runs the last four in order, which is what `run_all.py p4` expects.
`prepare.py` is left out because it streams 16 GB and takes ~25 minutes; run it
once, then everything here works off the cached feature table.

Run:  python -m practicals.p4_insider.train
      python -m practicals.p4_insider.train --budget 5 --causal
"""
from __future__ import annotations

import argparse

from . import evaluate, preprocess, train_logreg, train_rf


def main() -> None:
    ap = argparse.ArgumentParser(description="P4 pipeline")
    ap.add_argument("--budget", type=float, default=train_logreg.ALERT_BUDGET,
                    help="alerts per day the SOC can triage")
    ap.add_argument("--causal", action="store_true",
                    help="build baselines from strictly prior days only")
    ap.add_argument("--skip-rf", action="store_true",
                    help="Logistic Regression only (skip the ceiling model)")
    args = ap.parse_args()

    print("=" * 68)
    print("  STEP 1  preprocessing - chronological split + class balance")
    print("=" * 68)
    df = preprocess.load(causal=args.causal)
    feats = preprocess.feature_names(df)
    tr, va, te = preprocess.split(df)
    preprocess.describe(tr, va, te, feats)

    print("\n" + "=" * 68)
    print("  STEP 2  Logistic Regression - the deliverable")
    print("=" * 68)
    train_logreg.run(budget=args.budget, causal=args.causal)

    if not args.skip_rf:
        print("\n" + "=" * 68)
        print("  STEP 3  Random Forest - the accuracy ceiling")
        print("=" * 68)
        train_rf.run(budget=args.budget, causal=args.causal)

    print("\n" + "=" * 68)
    print("  STEP 4  evaluation - the test window, opened once")
    print("=" * 68)
    evaluate.run()

    print("\nP4 complete.")


if __name__ == "__main__":
    main()
