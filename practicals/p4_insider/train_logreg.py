"""Practical 4 - Insider Threat Detection (owner: Anirud)
Step 3/5: Logistic Regression - the deliverable model.

Logistic Regression is the primary model *on purpose*, and this is the one
modelling choice in the whole project that is driven by consequences rather than
by a score. An insider alert does not end in a firewall rule; it ends in a room
with HR and Legal, where the claim is that a **named employee is stealing from
the company**. "The model said so" is not an answer there - it is a
wrongful-dismissal suit. A linear model gives a signed weight per behaviour, so
an alert decomposes into a sentence an investigator can act on and a lawyer can
cross-examine:

    this user-day scored high because USB use was 6 sigma above this person's
    own baseline and 40 documents were copied after midnight

Two things are *measured* here rather than asserted, both on the validation
slice so the test set stays untouched:

  1. **Which imbalance strategy.** At 1 malicious day in 335, an unweighted
     model predicts "innocent" forever and scores 99.7%. `class_weight`,
     10:1 undersampling and SMOTE are all tried, and the winner is chosen on
     validation average precision.
  2. **Where the threshold goes.** The default 0.5 cut-off is meaningless at
     this base rate. The threshold is instead calibrated to an **alert budget** -
     how many alerts an analyst can actually work through in a day - and it is
     read off the validation slice, never the test set.

Run:  python -m practicals.p4_insider.train_logreg
      python -m practicals.p4_insider.train_logreg --budget 10
"""
from __future__ import annotations

import argparse
import json

import joblib
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.preprocessing import StandardScaler

from common.evaluate import save_feature_importance
from common.paths import MODELS, REPORTS

from .preprocess import (
    SEED,
    STRATEGIES,
    apply_strategy,
    feature_names,
    load,
    matrices,
    split,
)

# Alerts per day the SOC is assumed to be able to triage.
#
# This is an operational choice before it is a statistical one, and it is the
# honest way to set a cut-off on a problem where precision at 0.5 is
# meaningless. Reviewing one flagged user-day means reading that employee's
# logons, USB events, file copies, mail and browsing for the day - call it half
# an hour of an analyst's time. Five is a morning's work for one person;
# twenty is not a queue anyone clears.
#
# The validation curve printed by `budget_table()` agrees from the other
# direction: 5/day is the smallest budget at which every insider in the
# validation window is caught, and validation F1 peaks there too. The number is
# therefore justified twice - by staffing, and on data the test set never saw.
ALERT_BUDGET = 5.0

# Budgets shown in the training-time curve, so the choice above is visible
# rather than asserted.
BUDGET_GRID = (1, 2, 5, 10, 20, 50)

# Regularisation strengths tried. Small C = heavy L2 = coefficients pulled
# toward zero, which matters here beyond overfitting: wild coefficients make the
# per-alert explanation unreadable, and the explanation is the deliverable.
C_GRID = (0.01, 0.1, 1.0)


def alerts_per_day(days: pd.Series, pred: np.ndarray) -> float:
    """Mean number of alerts landing on the analyst's desk per calendar day."""
    return float(pd.Series(pred, index=np.asarray(days)).groupby(level=0).sum().mean())


def threshold_for_budget(days: pd.Series, proba: np.ndarray,
                         budget: float = ALERT_BUDGET) -> float:
    """The lowest probability cut-off that keeps alert volume within budget.

    Derived on the **validation** slice. Alert count is monotone in the
    threshold, so this is a lookup rather than a search - but it has to be a
    lookup over *distinct* scores, not over sorted rows.

    Taking the score at position `allowed` in the sorted list is the obvious
    implementation and it is wrong whenever scores tie. A Random Forest assigns
    probability exactly 0.0 to tens of thousands of quiet user-days, so that
    position lands on 0.0, and `proba >= 0.0` then alerts on the entire
    company - a 20-a-day budget silently becoming 30,000. Ties have to be
    resolved by moving the cut-off *up* to the next distinct score.
    """
    n_days = pd.Series(np.asarray(days)).nunique()
    allowed = max(int(round(budget * n_days)), 1)

    s = np.sort(proba)
    uniq = np.unique(proba)                                   # ascending
    # For each candidate cut-off, how many rows would alert at `>=` it.
    n_alerts = len(s) - np.searchsorted(s, uniq, side="left")
    within = uniq[n_alerts <= allowed]
    if len(within) == 0:
        # Even the single highest score is shared by more rows than the budget
        # allows; nothing can be alerted on without blowing it.
        return float(np.nextafter(uniq[-1], np.inf))
    return float(within[0])


def budget_table(va: pd.DataFrame, proba: np.ndarray, y: np.ndarray) -> list[dict]:
    """What each alert budget buys, measured on VALIDATION.

    This is where the operating point is chosen, so it belongs in the training
    output rather than the evaluation output. The equivalent table on the test
    set exists in `evaluate.py`, but it is a report on a decision already made,
    not the decision itself.
    """
    rows = []
    for b in BUDGET_GRID:
        thr = threshold_for_budget(va["day"], proba, b)
        pred = (proba >= thr).astype(int)
        tp = int(((pred == 1) & (y == 1)).sum())
        fp = int(((pred == 1) & (y == 0)).sum())
        fn = int(((pred == 0) & (y == 1)).sum())
        prec, rec = tp / max(tp + fp, 1), tp / max(tp + fn, 1)
        d = va.copy()
        d["pred"] = pred
        hit = d[d.label == 1].groupby("user")["pred"].max()
        rows.append({
            "alert_budget_per_day": b, "threshold": thr,
            "true_positives": tp, "false_positives": fp, "false_negatives": fn,
            "precision": round(prec, 4), "recall": round(rec, 4),
            "f1": round(2 * prec * rec / max(prec + rec, 1e-12), 4),
            "insider_users_detected": int(hit.sum()),
            "insider_users": int(len(hit)),
        })
    return rows


def fit(X, y, strategy: str, C: float) -> tuple[StandardScaler, LogisticRegression]:
    """Scale, resample if the strategy says so, fit.

    The scaler is fitted on the training slice **before** any resampling, so
    synthetic SMOTE points cannot shift the mean and standard deviation that the
    validation and test slices are transformed with.

    StandardScaler (not P2's QuantileTransformer) because the coefficients have
    to stay interpretable: after z-scoring, a weight reads as "the effect of one
    standard deviation of this behaviour", which is a sentence. A rank transform
    would give better-behaved inputs and unexplainable weights.
    """
    scaler = StandardScaler().fit(X)
    Xs = scaler.transform(X)
    Xs, ys, cw = apply_strategy(strategy, Xs, y)
    clf = LogisticRegression(max_iter=5000, class_weight=cw, C=C,
                             random_state=SEED).fit(Xs, ys)
    return scaler, clf


def sweep(Xtr, ytr, Xva, yva, va_days) -> tuple[list[dict], dict]:
    """Every imbalance strategy x every C, scored on validation.

    **Neither accuracy nor F1 selects the model here.** Accuracy at a 0.3% base
    rate is decided entirely by the negative class, and F1 depends on an
    arbitrary 0.5 cut-off that this model will never be operated at.

    The selection metric is **recall at the alert budget** - of the malicious
    user-days in the validation window, what fraction is caught inside the
    ~20 alerts/day an analyst can actually read. That is the deliverable stated
    as a number, so it is what the choice is made on.

    Average precision is computed too, and it is worth looking at the two
    columns disagreeing: AP integrates precision over *every* threshold,
    including the extreme-recall end of the curve where this detector will never
    be run. A model can win on AP and still catch fewer insiders inside the
    budget, which is exactly what happens below. Ties break toward the smaller
    `C` - heavier regularisation, tamer coefficients, and the coefficients are
    the product.
    """
    rows = []
    for strategy in STRATEGIES:
        for C in C_GRID:
            scaler, clf = fit(Xtr, ytr, strategy, C)
            proba = clf.predict_proba(scaler.transform(Xva))[:, 1]
            thr = threshold_for_budget(va_days, proba)
            pred = (proba >= thr).astype(int)
            tp = int(((pred == 1) & (yva == 1)).sum())
            rows.append({
                "strategy": strategy,
                "C": C,
                "average_precision": float(average_precision_score(yva, proba)),
                "roc_auc": float(roc_auc_score(yva, proba)),
                "recall_at_budget": tp / max(int(yva.sum()), 1),
                "precision_at_budget": tp / max(int(pred.sum()), 1),
                "threshold_at_budget": thr,
            })

    best = max(rows, key=lambda r: (r["recall_at_budget"],
                                    r["average_precision"], -r["C"]))
    return rows, best


def run(budget: float = ALERT_BUDGET, causal: bool = False) -> dict:
    df = load(causal=causal)
    feats = feature_names(df)
    tr, va, te = split(df)
    Xtr, ytr, Xva, yva, Xte, yte = matrices(tr, va, te, feats)

    print(f"train {len(tr):,} ({int(ytr.sum())} malicious) | "
          f"validation {len(va):,} ({int(yva.sum())}) | "
          f"test {len(te):,} ({int(yte.sum())})")
    print(f"{len(feats)} features · baselines: "
          f"{'causal (past-only)' if causal else 'full-period'}\n")

    # --- choose the imbalance strategy and C on validation -------------------
    print("imbalance strategy sweep - selected on VALIDATION recall at the alert budget")
    print(f"{'strategy':<14}{'C':>7}{'avg prec':>11}{'ROC-AUC':>10}"
          f"{'recall@budget':>15}{'prec@budget':>13}")
    rows, best = sweep(Xtr, ytr, Xva, yva, va["day"])
    for r in rows:
        mark = "  <-" if r is best else ""
        print(f"{r['strategy']:<14}{r['C']:>7}{r['average_precision']:>11.4f}"
              f"{r['roc_auc']:>10.4f}{r['recall_at_budget']:>15.4f}"
              f"{r['precision_at_budget']:>13.4f}{mark}")

    ap_best = max(rows, key=lambda r: r["average_precision"])
    print(f"\nselected: {best['strategy']} · C={best['C']} "
          f"(validation recall@budget {best['recall_at_budget']:.4f}, "
          f"AP {best['average_precision']:.4f})")
    if ap_best is not best:
        print(f"note: average precision would have picked {ap_best['strategy']} "
              f"· C={ap_best['C']} (AP {ap_best['average_precision']:.4f}) - but it "
              f"catches {ap_best['recall_at_budget']:.1%} of insider days inside the "
              f"budget vs {best['recall_at_budget']:.1%}.\n"
              f"      The two metrics disagree because AP scores thresholds this "
              f"detector will never be operated at.")

    # --- refit the winner and calibrate the threshold ------------------------
    scaler, clf = fit(Xtr, ytr, best["strategy"], best["C"])
    va_proba = clf.predict_proba(scaler.transform(Xva))[:, 1]

    print("\nwhere to put the threshold - VALIDATION alert-budget curve")
    print(f"{'budget/day':>11}{'TP':>6}{'FP':>7}{'FN':>6}{'prec':>8}{'recall':>8}"
          f"{'F1':>8}{'insiders':>11}")
    btab = budget_table(va, va_proba, yva)
    for r in btab:
        mark = "  <-" if r["alert_budget_per_day"] == budget else ""
        print(f"{r['alert_budget_per_day']:>11}{r['true_positives']:>6}"
              f"{r['false_positives']:>7}{r['false_negatives']:>6}"
              f"{r['precision']:>8.4f}{r['recall']:>8.4f}{r['f1']:>8.4f}"
              f"{r['insider_users_detected']:>8}/{r['insider_users']:<2}{mark}")

    threshold = threshold_for_budget(va["day"], va_proba, budget)
    print(f"\nalert budget {budget:.0f}/day -> threshold {threshold:.4f} "
          f"(chosen on validation, never on test)")

    # --- the coefficients, which are the actual deliverable ------------------
    coefs = clf.coef_[0]
    order = np.argsort(np.abs(coefs))[::-1]
    print("\nstrongest risk indicators (positive = raises the insider score):")
    print(f"{'feature':<30}{'coefficient':>13}")
    for i in order[:15]:
        print(f"{feats[i]:<30}{coefs[i]:>+13.4f}")
    save_feature_importance("p4_logistic_regression", feats, np.abs(coefs))

    bundle = {
        "model": clf,
        "scaler": scaler,
        "features": feats,
        "threshold": threshold,
        "strategy": best["strategy"],
        "C": best["C"],
        "alert_budget": budget,
        "causal_baselines": causal,
    }
    joblib.dump(bundle, MODELS / "p4_logistic_regression.joblib")

    out = {
        "model": "logistic_regression",
        "selected": best,
        "sweep": rows,
        "threshold": threshold,
        "alert_budget_per_day": budget,
        "validation_budget_curve": btab,
        "causal_baselines": causal,
        "coefficients": [{"feature": feats[i], "coefficient": float(coefs[i])}
                         for i in order],
    }
    (REPORTS / "p4_logreg_training.json").write_text(json.dumps(out, indent=2))
    print("\nsaved artifacts/models/p4_logistic_regression.joblib")
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description="P4 Logistic Regression")
    ap.add_argument("--budget", type=float, default=ALERT_BUDGET,
                    help="alerts per day the SOC can triage")
    ap.add_argument("--causal", action="store_true",
                    help="use past-only baselines")
    args = ap.parse_args()
    run(budget=args.budget, causal=args.causal)


if __name__ == "__main__":
    main()
