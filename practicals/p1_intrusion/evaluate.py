"""Practical 1 - Intrusion Detection (owner: Yash)
Step 4/4: evaluation - score the saved models and decide which one deploys.

Both trainers already print metrics for the model they just fitted. This file
exists because those numbers do not answer the question a SOC actually asks,
which is not "how good is the model" but "what happens to my alert queue".

What it adds:

  * **the majority baseline**, stated explicitly. Calling every flow benign
    scores ~0.9865 accuracy on this capture. Any accuracy figure that isn't
    compared against that number is decoration.
  * **a threshold sweep.** Both models output a probability; 0.5 is an arbitrary
    place to cut it. At 1.35% positives the useful operating points are usually
    well away from 0.5, and the sweep shows the precision/recall trade at each
    one along with the concrete alert count an analyst would receive.
  * **a head-to-head table** for the forest vs the LSTM, plus the ablation, in
    one JSON the write-up reads from.

Run:  python -m practicals.p1_intrusion.evaluate
"""
from __future__ import annotations

import json

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import torch
from sklearn.metrics import precision_recall_curve, average_precision_score

from common.evaluate import report
from common.paths import MODELS, REPORTS

from .preprocess import class_report, load_table, make_split
from .train_lstm import FlowLSTM


# --------------------------------------------------------------------------- #
# Scoring the saved artifacts
# --------------------------------------------------------------------------- #
def score_random_forest(name: str = "p1_random_forest"):
    """Reload the pickled forest and rescore the shared held-out split."""
    path = MODELS / f"{name}.joblib"
    if not path.exists():
        return None
    bundle = joblib.load(path)
    df, y, _ = load_table()
    _, te = make_split(y)
    X = df[bundle["features"]].to_numpy(dtype=np.float32)[te]
    return y[te], bundle["model"].predict_proba(X)[:, 1], bundle.get("strategy", "unknown")


def score_lstm(name: str = "p1_lstm"):
    """Reload the network and rescore its cached test sequences.

    The sequences are read from the npz the trainer saved rather than rebuilt,
    which guarantees these are the exact windows the model never saw - a rebuild
    would have to reproduce the groupby ordering byte for byte to be safe.
    """
    path = MODELS / f"{name}.pt"
    cache = MODELS / f"{name}_test.npz"
    if not (path.exists() and cache.exists()):
        return None
    ckpt = torch.load(path, map_location="cpu", weights_only=False)
    model = FlowLSTM(ckpt["n_features"])
    model.load_state_dict(ckpt["state_dict"])
    model.eval()

    d = np.load(cache)
    with torch.no_grad():
        logits = model(torch.from_numpy(d["X"])).numpy()
    return d["y"], 1 / (1 + np.exp(-logits))


# --------------------------------------------------------------------------- #
# Operating points
# --------------------------------------------------------------------------- #
def threshold_sweep(y_true, y_score, thresholds=(0.1, 0.25, 0.5, 0.75, 0.9)) -> list[dict]:
    """Precision / recall / alert volume at each cut-off.

    `alerts` is the row that matters operationally: a model with 0.60 precision
    raising 40 alerts a day is workable, and the same model raising 4,000 is not,
    even though the precision is identical.
    """
    y_true = np.asarray(y_true)
    rows = []
    for t in thresholds:
        pred = (np.asarray(y_score) >= t).astype(int)
        tp = int(((pred == 1) & (y_true == 1)).sum())
        fp = int(((pred == 1) & (y_true == 0)).sum())
        fn = int(((pred == 0) & (y_true == 1)).sum())
        prec = tp / max(tp + fp, 1)
        rec = tp / max(tp + fn, 1)
        rows.append({
            "threshold": t,
            "alerts": tp + fp,
            "true_positives": tp,
            "false_positives": fp,
            "missed_attacks": fn,
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(2 * prec * rec / max(prec + rec, 1e-9), 4),
        })
    return rows


def best_f1_threshold(y_true, y_score) -> dict:
    """The cut-off that maximises F1, found from the full PR curve."""
    prec, rec, thr = precision_recall_curve(y_true, y_score)
    f1 = 2 * prec * rec / np.maximum(prec + rec, 1e-9)
    i = int(np.argmax(f1[:-1]))  # last point has no matching threshold
    return {"threshold": float(thr[i]), "precision": float(prec[i]),
            "recall": float(rec[i]), "f1": float(f1[i])}


def plot_pr(curves: dict[str, tuple], out: str = "p1_pr_curves.png") -> None:
    """Precision-recall curves - the right curve for a 1.35% positive class.

    ROC is flattering under heavy imbalance because the false-positive rate is
    divided by a huge benign count, so a model can look excellent on ROC while
    burying the analyst. PR uses precision, which has the alert count in its
    denominator, and degrades visibly when that happens.
    """
    fig, ax = plt.subplots(figsize=(5.5, 4.5))
    for label, (y_true, y_score) in curves.items():
        prec, rec, _ = precision_recall_curve(y_true, y_score)
        ap = average_precision_score(y_true, y_score)
        ax.plot(rec, prec, lw=2, label=f"{label} (AP = {ap:.4f})")
    # A random classifier sits at the positive rate, which differs slightly
    # between flows and windows - the forest's split is the reference line.
    base = float(np.mean(list(curves.values())[0][0]))
    ax.axhline(base, ls="--", c="k", lw=1, label=f"random ({base:.4f})")
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_title("P1 - precision/recall, SSH brute force")
    ax.legend(loc="lower left", fontsize=8)
    fig.tight_layout()
    fig.savefig(REPORTS / out, dpi=130)
    plt.close(fig)


# --------------------------------------------------------------------------- #
def main() -> None:
    results, curves = {}, {}

    rf = score_random_forest()
    if rf is not None:
        y_true, y_score, strategy = rf
        print(f"\n=== Random Forest (imbalance strategy: {strategy}) ===")
        class_report(y_true, "test split")
        m = report("p1_random_forest_eval", y_true, (y_score >= 0.5).astype(int),
                   y_score, labels=["benign", "ssh-bruteforce"])
        m["imbalance_strategy"] = strategy
        m["average_precision"] = float(average_precision_score(y_true, y_score))
        m["threshold_sweep"] = threshold_sweep(y_true, y_score)
        m["best_f1_threshold"] = best_f1_threshold(y_true, y_score)
        m["majority_baseline_accuracy"] = float(np.mean(y_true == 0))
        results["random_forest"] = m
        curves["Random Forest (per flow)"] = (y_true, y_score)
        _print_sweep(m["threshold_sweep"])

    lstm = score_lstm()
    if lstm is not None:
        y_true, y_score = lstm
        print("\n=== LSTM (per 10-flow window) ===")
        class_report(y_true, "test windows")
        m = report("p1_lstm_eval", y_true, (y_score >= 0.5).astype(int),
                   y_score, labels=["benign", "ssh-bruteforce"])
        m["average_precision"] = float(average_precision_score(y_true, y_score))
        m["threshold_sweep"] = threshold_sweep(y_true, y_score)
        m["best_f1_threshold"] = best_f1_threshold(y_true, y_score)
        m["majority_baseline_accuracy"] = float(np.mean(y_true == 0))
        results["lstm"] = m
        curves["LSTM (10-flow window)"] = (y_true, y_score)
        _print_sweep(m["threshold_sweep"])

    if not results:
        raise SystemExit("No trained P1 models found - run train_rf.py / train_lstm.py first.")

    if curves:
        plot_pr(curves)

    # Carry forward whatever the trainers wrote, so the summary keeps the same
    # schema the write-up and dashboard already read.
    for slug, key in (("p1_random_forest_flow_only", "random_forest_flow_only"),
                      ("p1_rf_imbalance_sweep", "imbalance_sweep")):
        f = REPORTS / f"{slug}.json"
        if f.exists():
            results[key] = json.loads(f.read_text())

    (REPORTS / "p1_summary.json").write_text(json.dumps({
        "practical": "P1 - Intrusion Detection (SSH brute force)",
        "dataset": "CIC-IDS2017 Tuesday capture",
        "owner": "Yash",
        "note": ("The two models are scored on different units - the forest on "
                 "individual flows, the LSTM on 10-flow per-host windows - so "
                 "compare them on recall and alert volume, not raw counts."),
        "models": results,
    }, indent=2))

    print("\n--- head to head ---")
    for k in ("random_forest", "lstm"):
        if k in results:
            m = results[k]
            print(f"  {k:<16} f1={m['f1']:.4f}  recall={m['recall']:.4f}  "
                  f"precision={m['precision']:.4f}  AP={m['average_precision']:.4f}")
    print("\nEvaluation complete - artifacts/reports/p1_summary.json")


def _print_sweep(rows: list[dict]) -> None:
    print(f"  {'thr':>5} {'alerts':>8} {'TP':>6} {'FP':>6} {'missed':>7} "
          f"{'prec':>7} {'recall':>7} {'f1':>7}")
    for r in rows:
        print(f"  {r['threshold']:>5.2f} {r['alerts']:>8,} {r['true_positives']:>6,} "
              f"{r['false_positives']:>6,} {r['missed_attacks']:>7,} "
              f"{r['precision']:>7.4f} {r['recall']:>7.4f} {r['f1']:>7.4f}")


if __name__ == "__main__":
    main()
