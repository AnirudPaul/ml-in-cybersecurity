"""Practical 2 - Anomaly Identification (owner: Liza)
Step 4/4: evaluation - score the saved detectors and decide what deploys.

The trainers print metrics for the model they just fitted. This file answers the
questions those numbers do not:

  * **which view wins, and by how much.** Three feature views x two algorithms is
    six detectors. The comparison table is the practical's actual result: per-query
    detection sits at coin-flip, and windowing is what makes the problem solvable.

  * **what the alert budget costs.** The threshold is calibrated to let 5% of
    benign traffic alert. That is a choice, not a law. The budget sweep re-runs
    the calibration at 1%, 2%, 5% and 10% and reports the recall bought at each,
    which is the conversation an analyst actually has.

  * **which payloads hide best.** Per-scenario, per-payload recall. A small image
    tunnels in a few hundred queries; bulk video generates an obvious storm.

  * **is the ceiling the model or the data?** (`--ceiling`) Train a *supervised*
    classifier with full label access on the same features. If a model that is
    allowed to see the answers still cannot separate the classes, the limit is in
    the data and no amount of one-class tuning will fix it.

Run:  python -m practicals.p2_anomaly.evaluate
      python -m practicals.p2_anomaly.evaluate --ceiling
"""
from __future__ import annotations

import argparse
import json

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import average_precision_score, precision_recall_curve, roc_auc_score
from sklearn.model_selection import train_test_split

from common.evaluate import report
from common.paths import MODELS, REPORTS

from .preprocess import VIEWS, anomaly_score, calibrate_threshold, make_split

ALGOS = ("isolation_forest", "one_class_svm")
BUDGETS = (0.01, 0.02, 0.05, 0.10)


def score_saved(view: str, algo: str):
    """Reload a trained detector and rescore its held-out test slice."""
    path = MODELS / f"p2_{view}_{algo}.joblib"
    if not path.exists():
        return None
    b = joblib.load(path)
    _, cal, _tune, test, _ = make_split(view)
    X = b["scaler"].transform(test[b["features"]])
    return {
        "bundle": b,
        "y": test["label"].to_numpy(),
        "score": anomaly_score(b["model"], X),
        "cal_score": anomaly_score(b["model"], b["scaler"].transform(cal[b["features"]])),
        "test": test,
    }


def budget_sweep(cal_score, y_true, score) -> list[dict]:
    """Recall and alert volume at each alert budget.

    The threshold is re-derived from the **calibration** scores at each budget -
    never from the test set. This is the operational trade: a 1% budget means the
    SOC tolerates alerts on 1% of normal traffic, and the recall column says what
    that buys.
    """
    rows = []
    for fpr in BUDGETS:
        thr = calibrate_threshold(cal_score, fpr)
        pred = (score > thr).astype(int)
        tp = int(((pred == 1) & (y_true == 1)).sum())
        fp = int(((pred == 1) & (y_true == 0)).sum())
        fn = int(((pred == 0) & (y_true == 1)).sum())
        tn = int(((pred == 0) & (y_true == 0)).sum())
        prec = tp / max(tp + fp, 1)
        rec = tp / max(tp + fn, 1)
        rows.append({
            "alert_budget_fpr": fpr,
            "threshold": thr,
            "alerts": tp + fp,
            "true_positives": tp, "false_positives": fp,
            "false_negatives": fn, "true_negatives": tn,
            "actual_fpr": round(fp / max(fp + tn, 1), 5),
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(2 * prec * rec / max(prec + rec, 1e-9), 4),
        })
    return rows


def payload_breakdown(res) -> list[dict]:
    """Detection rate per scenario (light/heavy) and payload type."""
    b = res["bundle"]
    rows = res["test"][res["test"].label == 1].copy()
    X = b["scaler"].transform(rows[b["features"]])
    rows["detected"] = anomaly_score(b["model"], X) > b["threshold"]
    out = (rows.groupby(["scenario", "exfil_type"])["detected"]
           .agg(["mean", "count"]).reset_index())
    out.columns = ["scenario", "exfil_type", "detection_rate", "samples"]
    return out.to_dict("records")


def plot_pr(curves: dict, out: str = "p2_pr_curves.png") -> None:
    """Precision-recall curves for every detector that was found."""
    fig, ax = plt.subplots(figsize=(6, 4.8))
    for label, (y, s) in curves.items():
        prec, rec, _ = precision_recall_curve(y, s)
        ax.plot(rec, prec, lw=1.8, label=f"{label} (AP={average_precision_score(y, s):.3f})")
    ax.axhline(0.5, ls="--", c="k", lw=1, label="random (balanced test set)")
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_title("P2 - precision/recall, DNS exfiltration")
    ax.legend(loc="lower left", fontsize=7)
    fig.tight_layout()
    fig.savefig(REPORTS / out, dpi=130)
    plt.close(fig)


def supervised_ceiling(view: str, n: int = 60_000) -> dict:
    """How separable is this view *at all*, given full label access?

    A one-class detector scoring 0.11 F1 looks like a broken model. Training a
    supervised Random Forest - which sees every label, an advantage the real
    detector never has - answers whether anything better was ever possible. If
    the supervised ceiling is also low, the honest conclusion is that a single
    DNS query is weak evidence, and the fix is better features (windowing), not a
    better anomaly model.
    """
    from .preprocess import load_view

    df, feat_names = load_view(view)
    if len(df) > n:
        df = df.sample(n, random_state=42)
    X = df[feat_names].to_numpy(dtype=np.float32)
    y = df["label"].to_numpy()
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.3, stratify=y, random_state=42)
    clf = RandomForestClassifier(n_estimators=200, min_samples_leaf=2, n_jobs=-1,
                                 random_state=42, class_weight="balanced_subsample")
    clf.fit(Xtr, ytr)
    proba = clf.predict_proba(Xte)[:, 1]
    auc = float(roc_auc_score(yte, proba))
    print(f"  [{view:<9}] supervised Random Forest ceiling: ROC-AUC {auc:.4f} "
          f"({len(df):,} rows, {len(feat_names)} features)")
    return {"view": view, "roc_auc": auc, "rows": int(len(df)),
            "features": len(feat_names)}


def run(ceiling: bool = False) -> dict:
    results, curves, table = {}, {}, []
    for view in VIEWS:
        for algo in ALGOS:
            res = score_saved(view, algo)
            if res is None:
                continue
            key = f"{view}_{algo}"
            print(f"\n{'=' * 62}\n  {view} · {algo}\n{'=' * 62}")

            m = report(f"p2_{key}_eval", res["y"],
                       (res["score"] > res["bundle"]["threshold"]).astype(int),
                       res["score"], labels=["benign", "exfiltration"])
            m["average_precision"] = float(average_precision_score(res["y"], res["score"]))
            m["budget_sweep"] = budget_sweep(res["cal_score"], res["y"], res["score"])
            m["payload_breakdown"] = payload_breakdown(res)
            results[key] = m
            curves[f"{view} / {algo.replace('_', ' ')}"] = (res["y"], res["score"])

            tn, fp, fn, tp = np.array(m["confusion_matrix"]).ravel()
            table.append({"view": view, "algorithm": algo, "f1": m["f1"],
                          "accuracy": m["accuracy"], "precision": m["precision"],
                          "recall": m["recall"], "roc_auc": m.get("roc_auc"),
                          "TN": int(tn), "FP": int(fp), "FN": int(fn), "TP": int(tp)})

            print("  alert budget sweep (threshold re-derived on benign calibration data):")
            print(f"    {'budget':>7} {'alerts':>8} {'TP':>6} {'FP':>6} {'FN':>6} "
                  f"{'prec':>7} {'recall':>7} {'f1':>7}")
            for r in m["budget_sweep"]:
                print(f"    {r['alert_budget_fpr']:>7.0%} {r['alerts']:>8,} "
                      f"{r['true_positives']:>6,} {r['false_positives']:>6,} "
                      f"{r['false_negatives']:>6,} {r['precision']:>7.4f} "
                      f"{r['recall']:>7.4f} {r['f1']:>7.4f}")

    if not results:
        raise SystemExit("No trained P2 models found - run train_iforest.py / train_ocsvm.py first.")

    plot_pr(curves)

    print(f"\n{'=' * 78}\n  HEAD TO HEAD - three feature views x two algorithms\n{'=' * 78}")
    t = pd.DataFrame(table).sort_values("f1", ascending=False)
    print(t.to_string(index=False, float_format=lambda v: f"{v:.4f}"))

    best = t.iloc[0]
    print(f"\nbest detector: {best['view']} / {best['algorithm']}  (F1 {best['f1']:.4f})")

    winner = results[f"{best['view']}_{best['algorithm']}"]
    print(f"\nrecall by payload type ({best['view']} / {best['algorithm']}):")
    print(pd.DataFrame(winner["payload_breakdown"]).to_string(index=False))

    summary = {
        "practical": "P2 - Anomaly Identification (DNS exfiltration)",
        "dataset": "CIC-Bell-DNS-EXF-2021",
        "owner": "Liza",
        "approach": "one-class: trained on benign traffic only, no attack labels",
        "comparison": table,
        "best": f"{best['view']}_{best['algorithm']}",
        "detectors": results,
    }

    for slug, key in (("p2_brief_feature_ablation", "brief_feature_ablation"),
                      ("p2_windowed_ocsvm_nu_sweep", "ocsvm_nu_sweep")):
        f = REPORTS / f"{slug}.json"
        if f.exists():
            summary[key] = json.loads(f.read_text())

    if ceiling:
        print(f"\n{'=' * 62}\n  SUPERVISED CEILING - is the limit the model or the data?\n{'=' * 62}")
        summary["supervised_ceiling"] = {v: supervised_ceiling(v) for v in VIEWS}

    (REPORTS / "p2_summary.json").write_text(json.dumps(summary, indent=2, default=str))
    print("\nEvaluation complete - artifacts/reports/p2_summary.json")
    return summary


def main() -> None:
    ap = argparse.ArgumentParser(description="P2 evaluation")
    ap.add_argument("--ceiling", action="store_true",
                    help="also run the supervised-ceiling diagnostic (slower)")
    args = ap.parse_args()
    run(ceiling=args.ceiling)


if __name__ == "__main__":
    main()
