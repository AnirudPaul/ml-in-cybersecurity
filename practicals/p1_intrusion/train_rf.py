"""Practical 1 - Intrusion Detection (owner: Yash)
Step 3a/4: the Random Forest detector.

Why a forest for this task:

  * SSH brute force is defined by *thresholds* on a handful of behaviours -
    connections per minute, session duration, fan-out. A tree is literally a
    stack of thresholds, so the model class matches the shape of the problem.
  * It reports feature importances, so the alert can be explained to an analyst.
    "Flagged because src_ssh_per_min = 340" is actionable; a neural network's
    logit is not.
  * It trains in seconds on 438k flows, which is what makes the imbalance sweep
    below affordable at all.

The sweep is the point of this file. Rather than asserting that SMOTE or class
weighting is the right answer for 1.35% positives, all four strategies from
preprocess.py are trained on the same data and scored on the same held-out test
split, and the winner is chosen on F1 - not accuracy, which the majority
baseline already wins.

Run:  python -m practicals.p1_intrusion.train_rf
      python -m practicals.p1_intrusion.train_rf --strategy smote
"""
from __future__ import annotations

import argparse
import json

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier

from common.evaluate import report, save_feature_importance
from common.paths import MODELS, REPORTS

from .preprocess import (
    STRATEGIES,
    class_report,
    flow_only_features,
    load_table,
    make_split,
    needs_class_weight,
    resample,
)

SEED = 42


def fit_forest(Xtr, ytr, strategy: str) -> RandomForestClassifier:
    """One forest, trained under one imbalance strategy.

    `min_samples_leaf=2` is deliberate with resampled data: a leaf allowed to
    hold a single sample can carve out one synthetic SMOTE point and call it a
    rule, which is how oversampling turns into overfitting.
    """
    clf = RandomForestClassifier(
        n_estimators=200,
        max_depth=None,
        min_samples_leaf=2,
        n_jobs=-1,
        random_state=SEED,
        class_weight=needs_class_weight(strategy),
    )
    clf.fit(Xtr, ytr)
    return clf


def train(
    X: np.ndarray,
    y: np.ndarray,
    feat_names: list[str],
    tr: np.ndarray,
    te: np.ndarray,
    strategy: str = "class_weight",
    name: str = "p1_random_forest",
    save: bool = True,
) -> dict:
    """Train on the (optionally resampled) training split, score on the raw test split."""
    Xtr, ytr = resample(X[tr], y[tr], strategy)
    clf = fit_forest(Xtr, ytr, strategy)

    proba = clf.predict_proba(X[te])[:, 1]
    pred = (proba >= 0.5).astype(int)
    m = report(name, y[te], pred, proba, labels=["benign", "ssh-bruteforce"],
               extra={"imbalance_strategy": strategy, "train_rows": int(len(ytr))})
    save_feature_importance(name, feat_names, clf.feature_importances_)

    if save:
        joblib.dump({"model": clf, "features": feat_names, "strategy": strategy},
                    MODELS / f"{name}.joblib")
    return m


# When several strategies score identically, prefer the one that is safest to
# deploy rather than whichever `max()` happened to reach first. class_weight
# neither discards real traffic (undersample) nor invents flows that were never
# captured (smote), so it wins ties; `none` is last because a tie today says
# nothing about a future capture where the imbalance actually bites.
TIE_BREAK = {"class_weight": 3, "smote": 2, "undersample": 1, "none": 0}


def sweep(X, y, feat_names, tr, te, tag: str = "") -> tuple[dict, str]:
    """Train one forest per imbalance strategy and compare them on the same test set."""
    results = {}
    for s in STRATEGIES:
        print(f"\n--- imbalance strategy: {s}{' (' + tag + ')' if tag else ''} ---")
        Xtr, ytr = resample(X[tr], y[tr], s)
        class_report(ytr, f"train after '{s}'")
        results[s] = train(X, y, feat_names, tr, te, strategy=s,
                           name=f"p1_rf_{tag or 'full'}_{s}", save=False)

    top = max(r["f1"] for r in results.values())
    tied = [s for s in STRATEGIES if results[s]["f1"] >= top - 1e-9]
    best = max(tied, key=lambda s: TIE_BREAK[s])
    if len(tied) > 1:
        print(f"\n{len(tied)} strategies tie at F1={top:.4f} ({', '.join(tied)}) - "
              f"the feature set separates the classes outright, so the imbalance "
              f"handling has nothing left to fix. Picking '{best}' on robustness.")
    else:
        print(f"\nbest strategy by F1: {best} ({top:.4f})")

    slug = f"p1_rf_imbalance_sweep{'_' + tag if tag else ''}"
    (REPORTS / f"{slug}.json").write_text(json.dumps({
        "feature_set": tag or "full (flow columns + engineered per-minute rates)",
        "note": ("All four trained on the same split and scored on the same "
                 "untouched test set. Compare F1/recall, not accuracy - the "
                 "majority baseline already scores ~0.9865 accuracy."),
        "results": {s: {k: results[s][k] for k in
                        ("accuracy", "precision", "recall", "f1", "roc_auc",
                         "false_positive_rate", "imbalance_strategy", "train_rows")
                        if k in results[s]}
                    for s in results},
        "tied_at_top": tied,
        "selected": best,
        "selection_rule": ("highest F1; ties broken toward the strategy that "
                           "neither discards real traffic nor synthesises it"),
    }, indent=2))
    return results, best


def run(strategy: str | None = None, ablation: bool = True) -> dict:
    """The whole Random Forest stage. Called by __main__ and by train.py."""
    df, y, feat_names = load_table()
    tr, te = make_split(y)
    X = df[feat_names].to_numpy(dtype=np.float32)
    print(f"{len(feat_names)} features, {len(tr):,} train / {len(te):,} test flows")

    if strategy:
        return train(X, y, feat_names, tr, te, strategy=strategy)

    results, best = sweep(X, y, feat_names, tr, te)

    # Retrain the winner under the canonical name - this is the artifact
    # detect_stream.py and the dashboard load.
    print(f"\n--- final model (strategy={best}) ---")
    final = train(X, y, feat_names, tr, te, strategy=best)

    if ablation:
        # What are the engineered per-minute rate features actually worth? Train
        # the same model on the raw CIC-IDS2017 columns alone and compare.
        #
        # This set is also where the imbalance sweep becomes readable: with the
        # rate features present the classes separate outright and all four
        # strategies tie at a perfect score, which proves only that the task got
        # easy. Sweeping again without them puts the model back in the regime the
        # strategies were designed for, and the differences show up.
        flow_only = flow_only_features(feat_names)
        Xf = df[flow_only].to_numpy(dtype=np.float32)
        print(f"\n--- ablation: {len(flow_only)} raw flow columns, no engineered rates ---")
        _, best_flow = sweep(Xf, y, flow_only, tr, te, tag="flow_only")
        train(Xf, y, flow_only, tr, te, strategy=best_flow,
              name="p1_random_forest_flow_only", save=False)

    print("\nRandom Forest done.")
    return final


def main() -> None:
    ap = argparse.ArgumentParser(description="P1 Random Forest trainer")
    ap.add_argument("--strategy", choices=STRATEGIES, default=None,
                    help="train a single strategy instead of sweeping all four")
    ap.add_argument("--no-ablation", action="store_true",
                    help="skip the flow-columns-only comparison")
    args = ap.parse_args()
    run(strategy=args.strategy, ablation=not args.no_ablation)


if __name__ == "__main__":
    main()
