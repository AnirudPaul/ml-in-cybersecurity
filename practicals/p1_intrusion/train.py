"""Practical 1 - Intrusion Detection (owner: Yash)
Orchestrator: run the whole P1 pipeline end to end.

The work lives in four focused modules, each runnable on its own:

    prepare.py      raw CIC-IDS2017 CSV  ->  flow feature table
    preprocess.py   split, scale, and handle the 1.35% class imbalance
    train_rf.py     Random Forest        (per-flow classifier)
    train_lstm.py   LSTM                 (per-host flow sequences)
    evaluate.py     score both, sweep thresholds, write p1_summary.json

This file just runs the last four in order, which is what `run_all.py p1`
expects. Anything you want to change belongs in the module that owns it.

Run:  python -m practicals.p1_intrusion.train
      python -m practicals.p1_intrusion.train --skip-lstm
"""
from __future__ import annotations

import argparse

from . import evaluate, preprocess, train_lstm, train_rf


def main() -> None:
    ap = argparse.ArgumentParser(description="P1 pipeline")
    ap.add_argument("--skip-lstm", action="store_true", help="Random Forest only")
    ap.add_argument("--epochs", type=int, default=train_lstm.EPOCHS)
    args = ap.parse_args()

    print("=" * 62)
    print("  STEP 1  preprocessing + class balance")
    print("=" * 62)
    preprocess.main()

    print("\n" + "=" * 62)
    print("  STEP 2  Random Forest")
    print("=" * 62)
    train_rf.run()

    if not args.skip_lstm:
        print("\n" + "=" * 62)
        print("  STEP 3  LSTM over per-host flow sequences")
        print("=" * 62)
        df, _, feat_names = preprocess.load_table()
        train_lstm.train(df, feat_names, epochs=args.epochs)

    print("\n" + "=" * 62)
    print("  STEP 4  evaluation")
    print("=" * 62)
    evaluate.main()

    print("\nP1 complete.")


if __name__ == "__main__":
    main()
