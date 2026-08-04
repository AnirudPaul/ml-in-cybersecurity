"""Practical 4 - Insider Threat Detection (owner: Anirud)
Step 5/5: evaluation - score the saved models on the untouched test window.

The trainers print how each model looked on *validation*, which is where every
choice was made. This module opens the test slice for the first time and answers
the questions the training output cannot:

  * **the full contingency table** - TP, FP, FN, TN, precision, recall, F1,
    ROC-AUC, and the false-positive rate, for both models;

  * **what accuracy is worth here.** Predicting "nobody is ever an insider"
    scores 99.70%. Any accuracy number for P4 has to be read against that, so
    the do-nothing baseline is scored as a third model rather than mentioned in
    a footnote;

  * **the metric that actually matters** - per-*user* recall. Catching every day
    of a campaign is not the job; catching the person is. An investigator who
    gets one true alert about an employee pulls the rest of their history
    themselves;

  * **who gets missed.** Per-scenario recall across the three planted
    storylines, because a detector can be excellent at bulk theft and blind to
    the sysadmin who does one quiet thing;

  * **the alert-budget curve** - recall bought at 1, 5, 10, 20 and 50 alerts a
    day, with every threshold re-derived on validation. This is the table you
    put in front of management, and the row is their choice, not ours;

  * **whether the explanation is trustworthy** (`--stability`). The deliverable
    of this practical is a signed coefficient per behaviour. Bootstrap the
    training slice, refit, and count how often each coefficient keeps its sign.
    A weight that flips sign across resamples cannot be read out in an HR
    meeting, and it is better to know that than to quote it;

  * **what the full-period baselines were worth** (`--audit-leakage`). The
    z-scores in `prepare.py` are computed over each user's whole history,
    including days after the one being scored. A deployed detector cannot do
    that. This re-runs the entire pipeline with strictly past-only baselines and
    reports the difference.

Run:  python -m practicals.p4_insider.evaluate
      python -m practicals.p4_insider.evaluate --stability
      python -m practicals.p4_insider.evaluate --audit-leakage
"""
from __future__ import annotations

import argparse
import json

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score

from common.evaluate import report
from common.paths import MODELS, REPORTS

from . import plots
from .preprocess import feature_names, load, matrices, split
from .train_logreg import ALERT_BUDGET, fit, threshold_for_budget

MODEL_FILES = {
    "logistic_regression": "p4_logistic_regression.joblib",
    "random_forest": "p4_random_forest.joblib",
}

# Alert volumes a SOC might realistically commit to, per day.
BUDGETS = (1, 5, 10, 20, 50)

SCENARIO_NAMES = {
    1: "after-hours logon + removable drive + wikileaks upload, then resigns",
    2: "job-site surfing, then bulk thumb-drive theft before leaving",
    3: "disgruntled sysadmin: keylogger, supervisor's account, mass email",
}


def score(bundle, X) -> np.ndarray:
    """Probability of 'insider' for each user-day."""
    Xs = bundle["scaler"].transform(X) if bundle.get("scaler") is not None else X
    return bundle["model"].predict_proba(Xs)[:, 1]


def contingency(y, pred) -> dict:
    """TP / FP / FN / TN and everything derived from them, named plainly."""
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    return {
        "true_positives": tp, "false_positives": fp,
        "false_negatives": fn, "true_negatives": tn,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(2 * prec * rec / max(prec + rec, 1e-12), 4),
        "accuracy": round((tp + tn) / max(tp + fp + fn + tn, 1), 6),
        "false_positive_rate": round(fp / max(fp + tn, 1), 6),
        "false_negative_rate": round(fn / max(fn + tp, 1), 6),
    }


def alerts_per_day(days, pred) -> float:
    return float(pd.Series(np.asarray(pred), index=np.asarray(days))
                 .groupby(level=0).sum().mean())


def user_recall(te: pd.DataFrame, pred: np.ndarray) -> dict:
    """How many of the insiders were flagged *at least once* in the window.

    This is the headline number for P4 and it is deliberately not F1. An insider
    campaign runs for weeks; the investigation starts the first time the person
    surfaces. Missing days 4 and 5 of a campaign whose day 3 was flagged costs
    nothing, and per-user recall is the only metric that says so.
    """
    d = te.copy()
    d["pred"] = pred
    hit = d[d.label == 1].groupby("user")["pred"].max()
    return {
        "insider_users_in_test": int(len(hit)),
        "insider_users_detected": int(hit.sum()),
        "insider_user_recall": round(float(hit.mean()), 4) if len(hit) else 0.0,
        "missed_users": sorted(hit[hit == 0].index.tolist()),
    }


def scenario_recall(te: pd.DataFrame, pred: np.ndarray) -> list[dict]:
    """Detection rate per planted scenario - user-days and distinct users."""
    d = te.copy()
    d["pred"] = pred
    out = []
    for s, g in d[d.label == 1].groupby("scenario"):
        by_user = g.groupby("user")["pred"].max()
        out.append({
            "scenario": int(s),
            "description": SCENARIO_NAMES.get(int(s), ""),
            "malicious_user_days": int(len(g)),
            "user_days_detected": int(g["pred"].sum()),
            "user_day_recall": round(float(g["pred"].mean()), 4),
            "users": int(len(by_user)),
            "users_detected": int(by_user.sum()),
            "user_recall": round(float(by_user.mean()), 4),
        })
    return out


def budget_curve(va_days, va_proba, te, te_proba, yte) -> list[dict]:
    """Recall and alert volume at each candidate alert budget.

    Every threshold is re-derived from the **validation** scores, so no row of
    this table has seen the test labels. The budget is the operational knob: a
    SOC commits to reading N alerts a day, and this says what that buys.
    """
    rows = []
    for b in BUDGETS:
        thr = threshold_for_budget(va_days, va_proba, b)
        pred = (te_proba >= thr).astype(int)
        c = contingency(yte, pred)
        u = user_recall(te, pred)
        rows.append({
            "alert_budget_per_day": b,
            "threshold": round(thr, 6),
            "actual_alerts_per_day": round(alerts_per_day(te["day"], pred), 1),
            **c,
            "insider_user_recall": u["insider_user_recall"],
            "insider_users_detected": u["insider_users_detected"],
            "insider_users_in_test": u["insider_users_in_test"],
        })
    return rows


def do_nothing_baseline(yte) -> dict:
    """The model that says 'nobody is ever an insider'.

    Scored properly, as a competitor, because it beats our deliverable on
    accuracy and that fact is the whole reason accuracy is not quoted for P4.
    """
    return contingency(yte, np.zeros_like(yte))


def coefficient_stability(causal: bool, n_boot: int = 30) -> list[dict]:
    """How often does each coefficient keep its sign under resampling?

    An HR investigation rests on a sentence like "USB use across unfamiliar
    machines raised this score". That sentence is only honest if the weight
    behind it is stable. Refitting on bootstrap resamples of the training slice
    and counting sign agreement is a direct test of it.

    Expect the collinear pairs to score badly - `role_drift` and
    `role_drift_max` are the mean and the max of the same drift vector, so L2
    regularisation is free to shuffle weight between them, and the *pair* is
    stable while neither member is. Worth reporting rather than hiding: it is
    the honest limit of reading individual coefficients off a correlated feature
    set.
    """
    df = load(causal=causal)
    feats = feature_names(df)
    tr, _, _ = split(df)
    b = joblib.load(MODELS / MODEL_FILES["logistic_regression"])
    strategy, C = b.get("strategy", "undersample"), b.get("C", 0.1)

    X = tr[feats].to_numpy(np.float64)
    y = tr["label"].to_numpy()
    rng = np.random.default_rng(0)

    coefs = []
    for i in range(n_boot):
        idx = rng.integers(0, len(y), len(y))
        if y[idx].sum() < 10:      # a resample with almost no insiders is useless
            continue
        _, clf = fit(X[idx], y[idx], strategy, C)
        coefs.append(clf.coef_[0])
        if (i + 1) % 10 == 0:
            print(f"  bootstrap {i + 1}/{n_boot}")

    M = np.vstack(coefs)
    base = b["model"].coef_[0]
    out = []
    for j, f in enumerate(feats):
        agree = float(np.mean(np.sign(M[:, j]) == np.sign(base[j])))
        out.append({"feature": f, "coefficient": float(base[j]),
                    "sign_agreement": round(agree, 3),
                    "std": round(float(M[:, j].std()), 4)})
    out.sort(key=lambda r: -abs(r["coefficient"]))
    return out


def leakage_audit(budget: float = ALERT_BUDGET) -> dict:
    """Full-period baselines vs strictly past-only baselines.

    `prepare.py` z-scores each behaviour against the user's *entire* history.
    On 12 March that history includes 13 March, which a deployed detector does
    not have. The shortcut is standard in the CERT literature and it is still a
    shortcut, so this trains and scores the same model both ways and reports the
    gap. Whatever the answer, it is better stated than assumed.
    """
    results = {}
    for causal in (False, True):
        tag = "causal_past_only" if causal else "full_period"
        df = load(causal=causal)
        feats = feature_names(df)
        tr, va, te = split(df)
        Xtr, ytr, Xva, yva, Xte, yte = matrices(tr, va, te, feats)

        b = joblib.load(MODELS / MODEL_FILES["logistic_regression"])
        scaler, clf = fit(Xtr, ytr, b.get("strategy", "undersample"), b.get("C", 0.1))
        va_p = clf.predict_proba(scaler.transform(Xva))[:, 1]
        te_p = clf.predict_proba(scaler.transform(Xte))[:, 1]
        thr = threshold_for_budget(va["day"], va_p, budget)
        pred = (te_p >= thr).astype(int)

        results[tag] = {
            **contingency(yte, pred),
            "average_precision": round(float(average_precision_score(yte, te_p)), 4),
            **user_recall(te, pred),
        }
        print(f"  [{tag:<16}] recall {results[tag]['recall']:.4f} · "
              f"precision {results[tag]['precision']:.4f} · "
              f"AP {results[tag]['average_precision']:.4f} · "
              f"insiders caught {results[tag]['insider_users_detected']}"
              f"/{results[tag]['insider_users_in_test']}")

    a, c = results["full_period"], results["causal_past_only"]
    results["delta"] = {
        "recall": round(c["recall"] - a["recall"], 4),
        "precision": round(c["precision"] - a["precision"], 4),
        "average_precision": round(c["average_precision"] - a["average_precision"], 4),
        "insider_users_detected": c["insider_users_detected"] - a["insider_users_detected"],
    }
    return results


def draw_figures(summary, results, scored, curves, te, yte) -> list[str]:
    """Every chart, from numbers that have already been computed.

    Each figure is wrapped individually: a chart that cannot be drawn (an empty
    diagnostic, a degenerate axis) should cost that one image and nothing else,
    because by this point the metrics are already written and printed.
    """
    deployed = "logistic_regression"
    made: list[str] = []

    def draw(fn, *args, **kwargs) -> None:
        try:
            made.append(fn(*args, **kwargs))
        except Exception as exc:                       # noqa: BLE001
            print(f"  (figure {fn.__name__} skipped: {exc})")

    draw(plots.model_comparison, summary["comparison"])
    draw(plots.pr_curves, curves, float(yte.mean()))

    if deployed in results:
        m, s = results[deployed], scored[deployed]
        draw(plots.alert_budget, m["budget_curve"], m["alerts_per_day"], deployed)
        draw(plots.scenario_recall, m["scenario_recall"], SCENARIO_NAMES)
        draw(plots.score_distribution, yte, s["proba"], s["threshold"])
        draw(plots.alert_timeline, te, s["pred"], s["threshold"])

    coefs = (summary.get("logreg_training") or {}).get("coefficients")
    if coefs:
        draw(plots.coefficients, coefs)
    if summary.get("coefficient_stability"):
        draw(plots.coefficient_stability, summary["coefficient_stability"])
    if summary.get("leakage_audit"):
        draw(plots.leakage_audit, summary["leakage_audit"])

    print(f"\n{len(made)} figures written to artifacts/reports/:")
    for f in made:
        print(f"  {f}")
    return made


def run(stability: bool = False, audit: bool = False) -> dict:
    b0 = joblib.load(MODELS / MODEL_FILES["logistic_regression"])
    causal = bool(b0.get("causal_baselines", False))

    df = load(causal=causal)
    feats = feature_names(df)
    tr, va, te = split(df)
    Xtr, ytr, Xva, yva, Xte, yte = matrices(tr, va, te, feats)

    print("=" * 72)
    print("  P4 evaluation - test window opened for the first time")
    print("=" * 72)
    print(f"test slice: {te['day'].min().date()} -> {te['day'].max().date()}")
    print(f"  {len(te):,} user-days · {int(yte.sum())} malicious "
          f"({yte.mean():.4%}) · {te[te.label == 1]['user'].nunique()} insiders")
    print(f"  baselines: {'causal (past-only)' if causal else 'full-period'}")

    results, curves, table = {}, {}, []
    # Scores kept for the figures. The deliverable model gets the per-alert
    # charts; the forest only appears in the comparisons.
    scored: dict[str, dict] = {}

    for name, fname in MODEL_FILES.items():
        path = MODELS / fname
        if not path.exists():
            print(f"\n(skipping {name} - not trained yet)")
            continue
        bundle = joblib.load(path)
        if list(bundle["features"]) != list(feats):
            raise SystemExit(f"{name} was trained on different features - retrain it.")

        te_proba = score(bundle, Xte)
        va_proba = score(bundle, Xva)
        thr = bundle["threshold"]
        pred = (te_proba >= thr).astype(int)

        m = report(f"p4_{name}", yte, pred, te_proba,
                   labels=["normal", "insider"],
                   extra={"threshold": thr,
                          "alerts_per_day": alerts_per_day(te["day"], pred)})
        m.update(contingency(yte, pred))
        m["average_precision"] = float(average_precision_score(yte, te_proba))
        m.update(user_recall(te, pred))
        m["scenario_recall"] = scenario_recall(te, pred)
        m["budget_curve"] = budget_curve(va["day"], va_proba, te, te_proba, yte)
        results[name] = m
        curves[name.replace("_", " ")] = (yte, te_proba)
        scored[name] = {"proba": te_proba, "pred": pred, "threshold": thr}

        print(f"\n  contingency table at threshold {thr:.4f} "
              f"({m['alerts_per_day']:.1f} alerts/day)")
        print(f"    {'':<18}{'pred normal':>14}{'pred insider':>15}")
        print(f"    {'actual normal':<18}{m['true_negatives']:>14,}"
              f"{m['false_positives']:>15,}")
        print(f"    {'actual insider':<18}{m['false_negatives']:>14,}"
              f"{m['true_positives']:>15,}")
        print(f"    insiders caught: {m['insider_users_detected']}"
              f"/{m['insider_users_in_test']} "
              f"({m['insider_user_recall']:.1%})")
        if m["missed_users"]:
            print(f"    missed entirely: {', '.join(m['missed_users'])}")

        print("\n    recall by planted scenario:")
        for s in m["scenario_recall"]:
            print(f"      scenario {s['scenario']}: "
                  f"{s['users_detected']}/{s['users']} users, "
                  f"{s['user_days_detected']}/{s['malicious_user_days']} "
                  f"user-days ({s['user_day_recall']:.1%})")

        print("\n    alert budget curve (thresholds re-derived on validation):")
        print(f"      {'budget/day':>11}{'actual':>8}{'TP':>6}{'FP':>7}{'FN':>6}"
              f"{'prec':>8}{'recall':>8}{'F1':>8}{'insiders':>10}")
        for r in m["budget_curve"]:
            print(f"      {r['alert_budget_per_day']:>11}"
                  f"{r['actual_alerts_per_day']:>8.1f}{r['true_positives']:>6,}"
                  f"{r['false_positives']:>7,}{r['false_negatives']:>6,}"
                  f"{r['precision']:>8.4f}{r['recall']:>8.4f}{r['f1']:>8.4f}"
                  f"{r['insider_users_detected']:>6}/"
                  f"{r['insider_users_in_test']:<3}")

        table.append({"model": name, "accuracy": m["accuracy"],
                      "precision": m["precision"], "recall": m["recall"],
                      "f1": m["f1"], "roc_auc": m.get("roc_auc"),
                      "avg_prec": m["average_precision"],
                      "TP": m["true_positives"], "FP": m["false_positives"],
                      "FN": m["false_negatives"], "TN": m["true_negatives"],
                      "insider_recall": m["insider_user_recall"]})

    if not results:
        raise SystemExit("No trained P4 models found - run train_logreg.py first.")

    # --- the do-nothing baseline, scored as a competitor ---------------------
    nothing = do_nothing_baseline(yte)
    table.append({"model": "predict-nobody-is-an-insider",
                  "accuracy": nothing["accuracy"], "precision": nothing["precision"],
                  "recall": nothing["recall"], "f1": nothing["f1"],
                  "roc_auc": 0.5, "avg_prec": float(yte.mean()),
                  "TP": nothing["true_positives"], "FP": nothing["false_positives"],
                  "FN": nothing["false_negatives"], "TN": nothing["true_negatives"],
                  "insider_recall": 0.0})

    print(f"\n{'=' * 92}\n  HEAD TO HEAD on the test window\n{'=' * 92}")
    t = pd.DataFrame(table)
    print(t.to_string(index=False, float_format=lambda v: f"{v:.4f}"))
    print("\nRead the last row first. Predicting that nobody is ever an insider is the"
          "\nmost ACCURATE model on this table and it catches zero insiders. That is why"
          "\nP4 is judged on recall, per-user recall and the alert-budget curve - never"
          "\non accuracy.")

    summary = {
        "practical": "P4 - Insider Threat Detection",
        "dataset": "CERT Insider Threat r4.2",
        "owner": "Anirud",
        "deliverable_model": "logistic_regression",
        "baselines": "causal (past-only)" if causal else "full-period",
        "test_window": {"from": str(te["day"].min().date()),
                        "to": str(te["day"].max().date()),
                        "user_days": len(te),
                        "malicious_user_days": int(yte.sum()),
                        "insider_users": int(te[te.label == 1]["user"].nunique())},
        "comparison": table,
        "do_nothing_baseline": nothing,
        "results": results,
    }

    for slug, key in (("p4_logreg_training", "logreg_training"),
                      ("p4_rf_training", "rf_training"),
                      ("p4_preprocess", "preprocess")):
        f = REPORTS / f"{slug}.json"
        if f.exists():
            summary[key] = json.loads(f.read_text())

    if stability:
        print(f"\n{'=' * 72}\n  COEFFICIENT STABILITY - can this explanation be "
              f"said out loud?\n{'=' * 72}")
        st = coefficient_stability(causal)
        summary["coefficient_stability"] = st
        print(f"  {'feature':<30}{'coefficient':>13}{'sign agreement':>17}{'std':>9}")
        for r in st[:15]:
            flag = "" if r["sign_agreement"] >= 0.9 else "   <- unstable"
            print(f"  {r['feature']:<30}{r['coefficient']:>+13.4f}"
                  f"{r['sign_agreement']:>17.0%}{r['std']:>9.3f}{flag}")

    if audit:
        print(f"\n{'=' * 72}\n  LEAKAGE AUDIT - what did the full-period baselines "
              f"buy?\n{'=' * 72}")
        summary["leakage_audit"] = leakage_audit()
        d = summary["leakage_audit"]["delta"]
        print(f"\n  moving to strictly past-only baselines changes recall by "
              f"{d['recall']:+.4f},\n  precision by {d['precision']:+.4f} and "
              f"insiders caught by {d['insider_users_detected']:+d}.")

    # --- figures -------------------------------------------------------------
    # Drawn last, after every table has already been computed and printed, so a
    # plotting failure can never cost us the metrics. Placed here rather than
    # earlier so the stability and leakage diagnostics get charts too.
    summary["figures"] = draw_figures(summary, results, scored, curves, te, yte)

    (REPORTS / "p4_summary.json").write_text(json.dumps(summary, indent=2, default=str))
    print("\nEvaluation complete - artifacts/reports/p4_summary.json")
    return summary


def main() -> None:
    ap = argparse.ArgumentParser(description="P4 evaluation")
    ap.add_argument("--stability", action="store_true",
                    help="bootstrap the coefficients and report sign agreement")
    ap.add_argument("--audit-leakage", action="store_true", dest="audit",
                    help="compare full-period vs strictly past-only baselines")
    args = ap.parse_args()
    run(stability=args.stability, audit=args.audit)


if __name__ == "__main__":
    main()
