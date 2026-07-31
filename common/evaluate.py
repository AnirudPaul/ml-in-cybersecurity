"""Shared evaluation + reporting helpers.

Every practical funnels its results through `report()` so the four write-ups and
the dashboard all read from an identical metrics schema.
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # headless: practicals run fine over SSH / in a VM
import matplotlib.pyplot as plt
import numpy as np
from sklearn.metrics import (
    ConfusionMatrixDisplay,
    accuracy_score,
    auc,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_curve,
)

from .paths import REPORTS


def report(
    name: str,
    y_true,
    y_pred,
    y_score=None,
    labels: list[str] | None = None,
    extra: dict | None = None,
) -> dict:
    """Score a model, save a confusion matrix + ROC curve, return the metrics.

    `name` is a slug like "p1_random_forest" and drives every output filename.
    """
    y_true = np.asarray(y_true)
    y_pred = np.asarray(y_pred)
    binary = len(np.unique(y_true)) <= 2
    avg = "binary" if binary else "macro"

    metrics = {
        "model": name,
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, average=avg, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, average=avg, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, average=avg, zero_division=0)),
        "support": int(len(y_true)),
    }

    cm = confusion_matrix(y_true, y_pred)
    metrics["confusion_matrix"] = cm.tolist()
    metrics["labels"] = labels or [str(c) for c in np.unique(y_true)]

    if binary and cm.shape == (2, 2):
        tn, fp, fn, tp = cm.ravel()
        # False-positive rate is the number a SOC analyst actually cares about:
        # it decides whether the alert queue is workable.
        metrics["false_positive_rate"] = float(fp / (fp + tn)) if (fp + tn) else 0.0
        metrics["false_negative_rate"] = float(fn / (fn + tp)) if (fn + tp) else 0.0

    if y_score is not None and binary:
        fpr, tpr, _ = roc_curve(y_true, y_score)
        metrics["roc_auc"] = float(auc(fpr, tpr))
        _plot_roc(name, fpr, tpr, metrics["roc_auc"])

    metrics["classification_report"] = classification_report(
        y_true, y_pred, target_names=labels, zero_division=0, output_dict=True
    )
    if extra:
        metrics.update(extra)

    _plot_confusion(name, cm, metrics["labels"])

    out = REPORTS / f"{name}.json"
    out.write_text(json.dumps(metrics, indent=2))

    _print_summary(name, metrics, labels)
    return metrics


def _plot_confusion(name: str, cm: np.ndarray, labels: list[str]) -> None:
    n = len(labels)
    fig, ax = plt.subplots(figsize=(max(4, n * 0.8), max(3.5, n * 0.7)))
    ConfusionMatrixDisplay(cm, display_labels=labels).plot(
        ax=ax, cmap="Blues", colorbar=False, xticks_rotation=45 if n > 4 else 0
    )
    ax.set_title(f"{name} - confusion matrix")
    fig.tight_layout()
    fig.savefig(REPORTS / f"{name}_confusion.png", dpi=130)
    plt.close(fig)


def _plot_roc(name: str, fpr, tpr, roc_auc: float) -> None:
    fig, ax = plt.subplots(figsize=(5, 4.5))
    ax.plot(fpr, tpr, lw=2, label=f"AUC = {roc_auc:.4f}")
    ax.plot([0, 1], [0, 1], "k--", lw=1, label="chance")
    ax.set_xlabel("False positive rate")
    ax.set_ylabel("True positive rate")
    ax.set_title(f"{name} - ROC")
    ax.legend(loc="lower right")
    fig.tight_layout()
    fig.savefig(REPORTS / f"{name}_roc.png", dpi=130)
    plt.close(fig)


def save_feature_importance(name: str, names: list[str], importances, top: int = 15) -> None:
    """Bar chart of the strongest features - this is what makes the model defensible."""
    idx = np.argsort(importances)[::-1][:top]
    fig, ax = plt.subplots(figsize=(7, 0.35 * len(idx) + 1.5))
    ax.barh([names[i] for i in idx][::-1], np.asarray(importances)[idx][::-1], color="#2b6cb0")
    ax.set_title(f"{name} - top {len(idx)} features")
    ax.set_xlabel("importance")
    fig.tight_layout()
    fig.savefig(REPORTS / f"{name}_features.png", dpi=130)
    plt.close(fig)

    (REPORTS / f"{name}_features.json").write_text(
        json.dumps([{"feature": names[i], "importance": float(importances[i])} for i in idx], indent=2)
    )


def _print_summary(name: str, m: dict, labels) -> None:
    print(f"\n{'=' * 62}\n  {name}\n{'=' * 62}")
    for k in ("accuracy", "precision", "recall", "f1", "roc_auc"):
        if k in m:
            print(f"  {k:<22} {m[k]:.4f}")
    for k in ("false_positive_rate", "false_negative_rate"):
        if k in m:
            print(f"  {k:<22} {m[k]:.5f}")
    print(f"  {'test samples':<22} {m['support']:,}")
