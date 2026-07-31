"""Practical 4 - Insider Threat Detection (owner: Anirud)
Step 2/2: flag malicious user-days with an interpretable model.

Logistic Regression is the primary model *on purpose*. An insider alert ends up
in front of HR and Legal, where "the model said so" is not an acceptable answer.
A linear model gives a signed coefficient per behaviour, so an alert can be
explained as: "this user-day scored high because USB use was 6 sigma above their
own baseline and 40 documents were copied after midnight."

A Random Forest is trained alongside purely as an accuracy ceiling - if the gap
is small, the interpretable model costs nothing.

The split is CHRONOLOGICAL. Insider campaigns unfold over months, so a random
split would train on the end of an incident and test on its beginning.

Run:  python -m practicals.p4_insider.train
"""
from __future__ import annotations

import json

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from common.evaluate import report, save_feature_importance
from common.paths import FEATURES, MODELS, REPORTS

DATA = FEATURES / "p4_user_days.parquet"
SEED = 42
SPLIT_QUANTILE = 0.7  # first 70% of the calendar trains, last 30% tests


def load():
    df = pd.read_parquet(DATA).sort_values("day")
    drop = {"user", "day", "label", "role"}
    feats = [c for c in df.columns if c not in drop]

    cut = df["day"].quantile(SPLIT_QUANTILE)
    tr, te = df[df["day"] <= cut], df[df["day"] > cut]
    print(f"chronological split at {cut.date()}")
    print(f"  train {len(tr):,} user-days ({int(tr.label.sum())} malicious)")
    print(f"  test  {len(te):,} user-days ({int(te.label.sum())} malicious)")
    return tr, te, feats


def alerts_per_day(df: pd.DataFrame, pred: np.ndarray) -> float:
    """How many alerts land on the analyst's desk each day, on average."""
    return float(pd.Series(pred, index=df["day"].values).groupby(level=0).sum().mean())


def main() -> None:
    tr, te, feats = load()
    Xtr, ytr = tr[feats].to_numpy(np.float64), tr["label"].to_numpy()
    Xte, yte = te[feats].to_numpy(np.float64), te["label"].to_numpy()

    results = {}

    # --- Logistic Regression (the deliverable) ------------------------------
    lr = Pipeline([
        ("scale", StandardScaler()),
        # class_weight balanced is mandatory here: malicious user-days are ~0.3%
        # of the data, so the unweighted model predicts "benign" forever.
        ("clf", LogisticRegression(max_iter=2000, class_weight="balanced",
                                   C=0.1, random_state=SEED)),
    ]).fit(Xtr, ytr)

    proba = lr.predict_proba(Xte)[:, 1]
    pred = (proba >= 0.5).astype(int)
    results["logistic_regression"] = report(
        "p4_logistic_regression", yte, pred, proba, labels=["normal", "insider"],
        extra={"alerts_per_day": alerts_per_day(te, pred)},
    )

    coefs = lr.named_steps["clf"].coef_[0]
    save_feature_importance("p4_logistic_regression", feats, np.abs(coefs))

    print("\n  strongest risk indicators (positive = raises insider score):")
    order = np.argsort(np.abs(coefs))[::-1][:12]
    for i in order:
        print(f"    {feats[i]:<28} {coefs[i]:+.4f}")

    joblib.dump({"model": lr, "features": feats}, MODELS / "p4_logistic_regression.joblib")

    # --- Random Forest (accuracy ceiling) -----------------------------------
    rf = RandomForestClassifier(n_estimators=300, min_samples_leaf=2,
                                class_weight="balanced_subsample",
                                random_state=SEED, n_jobs=-1).fit(Xtr, ytr)
    rf_proba = rf.predict_proba(Xte)[:, 1]
    rf_pred = (rf_proba >= 0.5).astype(int)
    results["random_forest"] = report(
        "p4_random_forest", yte, rf_pred, rf_proba, labels=["normal", "insider"],
        extra={"alerts_per_day": alerts_per_day(te, rf_pred)},
    )
    joblib.dump({"model": rf, "features": feats}, MODELS / "p4_random_forest.joblib")

    # --- Operating point sweep ---------------------------------------------
    # Precision at 0.5 is meaningless at this class balance; what management
    # actually asks is "how many insiders do we catch for N alerts a day?"
    print(f"\n{'threshold':>10}{'alerts/day':>13}{'recall':>10}{'precision':>12}")
    sweep = []
    for t in (0.5, 0.7, 0.8, 0.9, 0.95, 0.99):
        p = (proba >= t).astype(int)
        tp = int(((p == 1) & (yte == 1)).sum())
        rec = tp / max(int(yte.sum()), 1)
        prec = tp / max(int(p.sum()), 1)
        apd = alerts_per_day(te, p)
        sweep.append({"threshold": t, "alerts_per_day": apd,
                      "recall": rec, "precision": prec})
        print(f"{t:>10.2f}{apd:>13.1f}{rec:>10.3f}{prec:>12.4f}")
    results["threshold_sweep"] = sweep

    # --- Per-scenario recall ------------------------------------------------
    caught = te.copy()
    caught["pred"] = pred
    hit = caught[caught.label == 1].groupby("user")["pred"].max()
    print(f"\ninsider users in test window: {len(hit)}")
    print(f"  detected at least once: {int(hit.sum())} ({hit.mean() * 100:.1f}%)")
    results["insider_user_recall"] = float(hit.mean())
    results["insider_users_in_test"] = int(len(hit))

    (REPORTS / "p4_summary.json").write_text(json.dumps({
        "practical": "P4 - Insider Threat Detection",
        "dataset": "CERT Insider Threat r4.2",
        "owner": "Anirud",
        "results": results,
    }, indent=2, default=str))
    print("\nP4 complete.")


if __name__ == "__main__":
    main()
