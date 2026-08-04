"""Practical 4 - Insider Threat Detection (owner: Anirud)
Step 4/5: Random Forest - the accuracy ceiling, not the deliverable.

The brief specifies Logistic Regression, and §6 of the write-up defends that on
interpretability grounds. That defence is only worth something if the cost of it
is known, so a Random Forest is trained on exactly the same split, with exactly
the same features, purely to answer: **how much accuracy does interpretability
cost us here?**

If the gap is small, the linear model is free and the brief's instinct was right.
If the gap is large, the honest write-up says so and argues that the
explainability is worth the points anyway.

Trained on the same train slice, tuned on the same validation slice, scored on
the same untouched test slice - otherwise the comparison measures effort rather
than algorithms.

Run:  python -m practicals.p4_insider.train_rf
"""
from __future__ import annotations

import argparse
import json

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import average_precision_score, roc_auc_score

from common.evaluate import save_feature_importance
from common.paths import MODELS, REPORTS

from .preprocess import SEED, feature_names, load, matrices, split
from .train_logreg import ALERT_BUDGET, threshold_for_budget

# min_samples_leaf is the knob that matters at this imbalance. With the default
# of 1 the forest can grow a leaf around every single malicious user-day and
# memorise the 514 insider days in the training window instead of learning what
# they have in common.
LEAF_GRID = (1, 2, 5, 20)


def run(budget: float = ALERT_BUDGET, causal: bool = False) -> dict:
    df = load(causal=causal)
    feats = feature_names(df)
    tr, va, te = split(df)
    Xtr, ytr, Xva, yva, Xte, yte = matrices(tr, va, te, feats)

    print(f"train {len(tr):,} ({int(ytr.sum())} malicious) | "
          f"validation {len(va):,} ({int(yva.sum())})")
    print("\nmin_samples_leaf sweep - selected on VALIDATION recall at the alert budget")
    print(f"{'leaf':>6}{'avg prec':>11}{'ROC-AUC':>10}{'recall@budget':>15}"
          f"{'prec@budget':>13}")

    rows = []
    for leaf in LEAF_GRID:
        clf = RandomForestClassifier(
            n_estimators=300, min_samples_leaf=leaf,
            class_weight="balanced_subsample", random_state=SEED, n_jobs=-1,
        ).fit(Xtr, ytr)
        proba = clf.predict_proba(Xva)[:, 1]
        thr = threshold_for_budget(va["day"], proba, budget)
        pred = (proba >= thr).astype(int)
        tp = int(((pred == 1) & (yva == 1)).sum())
        r = {
            "min_samples_leaf": leaf,
            "average_precision": float(average_precision_score(yva, proba)),
            "roc_auc": float(roc_auc_score(yva, proba)),
            "recall_at_budget": tp / max(int(yva.sum()), 1),
            "precision_at_budget": tp / max(int(pred.sum()), 1),
        }
        rows.append(r)
        print(f"{leaf:>6}{r['average_precision']:>11.4f}{r['roc_auc']:>10.4f}"
              f"{r['recall_at_budget']:>15.4f}{r['precision_at_budget']:>13.4f}")

    best = max(rows, key=lambda r: (r["recall_at_budget"], r["average_precision"]))
    print(f"\nselected min_samples_leaf={best['min_samples_leaf']}")

    clf = RandomForestClassifier(
        n_estimators=300, min_samples_leaf=best["min_samples_leaf"],
        class_weight="balanced_subsample", random_state=SEED, n_jobs=-1,
    ).fit(Xtr, ytr)
    threshold = threshold_for_budget(va["day"], clf.predict_proba(Xva)[:, 1], budget)
    print(f"alert budget {budget:.0f}/day -> threshold {threshold:.4f} "
          f"(chosen on validation)")

    save_feature_importance("p4_random_forest", feats, clf.feature_importances_)
    order = np.argsort(clf.feature_importances_)[::-1]
    print("\ntop features by impurity importance:")
    for i in order[:10]:
        print(f"  {feats[i]:<30}{clf.feature_importances_[i]:.4f}")
    print("\nNote these are UNSIGNED. The forest can say a behaviour mattered, "
          "not\nwhether more of it is worse - which is the whole reason the "
          "deliverable is linear.")

    joblib.dump({"model": clf, "scaler": None, "features": feats,
                 "threshold": threshold, "alert_budget": budget,
                 "causal_baselines": causal},
                MODELS / "p4_random_forest.joblib")

    out = {"model": "random_forest", "selected": best, "sweep": rows,
           "threshold": threshold, "alert_budget_per_day": budget,
           "causal_baselines": causal}
    (REPORTS / "p4_rf_training.json").write_text(json.dumps(out, indent=2))
    print("\nsaved artifacts/models/p4_random_forest.joblib")
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description="P4 Random Forest ceiling")
    ap.add_argument("--budget", type=float, default=ALERT_BUDGET)
    ap.add_argument("--causal", action="store_true")
    args = ap.parse_args()
    run(budget=args.budget, causal=args.causal)


if __name__ == "__main__":
    main()
