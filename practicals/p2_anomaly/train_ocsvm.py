"""Practical 2 - Anomaly Identification (owner: Liza)
Step 3b/4: the One-Class SVM detector.

**How it works.** A standard SVM finds the hyperplane that best separates two
labelled classes. A One-Class SVM has only one class, so it solves a different
problem: find the boundary that encloses the training data as *tightly* as
possible while leaving a controlled fraction of it outside. Anything falling
outside that boundary at scoring time is an anomaly.

The `rbf` kernel is what makes this work on real data. It maps every point into
an infinite-dimensional space where the enclosing boundary is a simple sphere;
projected back, that sphere becomes an arbitrarily shaped contour wrapped around
the benign region. The model never needs to be told what shape "normal" is.

**`nu` is the parameter to understand** - it is simultaneously:
  * an upper bound on the fraction of training points allowed outside the
    boundary (i.e. treated as outliers during fitting), and
  * a lower bound on the fraction of points used as support vectors.

`nu=0.05` says "assume up to 5% of my benign profile is contaminated". Set it too
low and the boundary stretches to swallow every noisy benign point, including any
that are genuinely odd; set it high and the boundary tightens around the dense
core of normal traffic.

**This one number decides whether the SVM is competitive**, and the textbook
default is wrong here: on the windowed view `nu=0.05` gives F1 0.75 while a
tighter boundary gives ~0.98. Nothing in benign-only data reveals that, so `nu`
is selected on the small labelled tune slice from preprocess.py - see
`nu_sweep()`. Reporting the default and concluding "the SVM is worse than the
forest" would have been a statement about an untuned hyperparameter, not about
the algorithm.

**The cost.** Fitting is roughly O(n²)-O(n³) in the number of samples. Measured
on the stateless view: **0.04s at 5,000 rows, 0.35s at 15,000, 3.38s at 40,000**
- 8x the data for ~85x the time, which is the quadratic curve showing itself.
The Isolation Forest is linear and takes 0.5-0.7s at all three sizes. So the
subsample cap exists for scaling behaviour, not because 40,000 rows hurt today;
on a real resolver log of millions of queries the SVM is simply not an option.

**Fairness note worth having ready.** The cap only binds on the two per-record
views. The *windowed* view - the one that actually works and the one that gets
deployed - has a benign profile of 4,628 rows, well under the cap, so both
detectors train on exactly the same data there and the comparison is like for
like. The SVM's lower score on that view is a real result, not a data handicap.

It is kept because the brief names both algorithms and because the comparison is
itself the finding: on heavy-tailed, mixed-unit count data, a boundary method
built on distances loses to a method that never measures distance at all.

Run:  python -m practicals.p2_anomaly.train_ocsvm
      python -m practicals.p2_anomaly.train_ocsvm --view windowed --nu-sweep
"""
from __future__ import annotations

import argparse
import json
import time

import joblib
import numpy as np
from sklearn.metrics import f1_score, roc_auc_score
from sklearn.svm import OneClassSVM

from common.evaluate import report
from common.paths import MODELS, REPORTS

from .preprocess import (
    SEED,
    TARGET_FPR,
    VIEWS,
    anomaly_score,
    calibrate_threshold,
    describe_split,
    fit_scaler,
    make_split,
)

N_SVM_TRAIN = 15_000    # quadratic fit cost - this is the affordable ceiling
NU = 0.05
GAMMA = "scale"


def subsample(X: np.ndarray, n: int = N_SVM_TRAIN) -> np.ndarray:
    rng = np.random.default_rng(SEED)
    if len(X) <= n:
        return X
    return X[rng.choice(len(X), n, replace=False)]


def train_view(view: str, nu: float = NU, save: bool = True) -> dict:
    train, cal, tune, test, feat_names = make_split(view)
    describe_split(view, train, cal, tune, test, feat_names)

    scaler = fit_scaler(train[feat_names])
    Xtr = scaler.transform(train[feat_names])
    fit_X = subsample(Xtr)
    capped = " (subsampled from %s - quadratic fit cost)" % f"{len(Xtr):,}" if len(fit_X) < len(Xtr) \
        else " (the full benign profile - no subsampling, so this is like-for-like with the forest)"
    print(f"fitting One-Class SVM on {len(fit_X):,} benign samples{capped}, nu={nu} ...")

    t0 = time.time()
    model = OneClassSVM(kernel="rbf", gamma=GAMMA, nu=nu).fit(fit_X)
    fit_seconds = time.time() - t0
    print(f"  fitted in {fit_seconds:.1f}s, {len(model.support_):,} support vectors "
          f"({100 * len(model.support_) / len(fit_X):.1f}% of the training sample)")

    threshold = calibrate_threshold(anomaly_score(model, scaler.transform(cal[feat_names])))
    score = anomaly_score(model, scaler.transform(test[feat_names]))
    pred = (score > threshold).astype(int)

    name = f"p2_{view}_one_class_svm"
    m = report(name, test["label"].to_numpy(), pred, score,
               labels=["benign", "exfiltration"],
               extra={"threshold": threshold, "target_fpr": TARGET_FPR,
                      "nu": nu, "gamma": GAMMA, "train_benign": len(fit_X),
                      "support_vectors": int(len(model.support_)),
                      "fit_seconds": round(fit_seconds, 2)})

    if save:
        joblib.dump({"model": model, "scaler": scaler, "features": feat_names,
                     "threshold": threshold, "view": view},
                    MODELS / f"{name}.joblib")
    return m


NU_GRID = (0.01, 0.05, 0.1, 0.2, 0.3, 0.5)


def nu_sweep(view: str, values=NU_GRID) -> tuple[dict, float]:
    """Choose `nu` on the labelled tuning slice, and report what it costs.

    **Why this needs its own function.** `nu` matters enormously here - it moves
    F1 on the windowed view from 0.75 to 0.98 - and the default 0.05 is not the
    right value. But there is no benign-only way to discover that: the model has
    to be shown some anomalies to know whether its boundary is too loose. That is
    the honest limitation of one-class methods, and the fix is the small labelled
    tune slice from preprocess.py.

    Both columns are printed. The tune column is what selection is allowed to
    use; the test column is shown only so the gap between them is visible - if
    the two disagree wildly, the tuning slice is too small to trust. They are
    never allowed to swap roles.
    """
    train, cal, tune, test, feat_names = make_split(view)
    scaler = fit_scaler(train[feat_names])
    fit_X = subsample(scaler.transform(train[feat_names]))
    Xcal = scaler.transform(cal[feat_names])
    Xtune, ytune = scaler.transform(tune[feat_names]), tune["label"].to_numpy()
    Xte, yte = scaler.transform(test[feat_names]), test["label"].to_numpy()

    out = {}
    print(f"  {'nu':<6} {'tune F1':>8} {'tune AUC':>9} | {'test F1':>8} {'test AUC':>9} {'SVs':>7}")
    for nu in values:
        model = OneClassSVM(kernel="rbf", gamma=GAMMA, nu=nu).fit(fit_X)
        thr = calibrate_threshold(anomaly_score(model, Xcal))
        s_tune, s_test = anomaly_score(model, Xtune), anomaly_score(model, Xte)
        out[str(nu)] = {
            "tune_f1": float(f1_score(ytune, (s_tune > thr).astype(int))),
            "tune_roc_auc": float(roc_auc_score(ytune, s_tune)),
            "test_f1": float(f1_score(yte, (s_test > thr).astype(int))),
            "test_roc_auc": float(roc_auc_score(yte, s_test)),
            "support_vectors": int(len(model.support_)),
        }
        r = out[str(nu)]
        print(f"  {nu:<6} {r['tune_f1']:>8.4f} {r['tune_roc_auc']:>9.4f} | "
              f"{r['test_f1']:>8.4f} {r['test_roc_auc']:>9.4f} {r['support_vectors']:>7,}")

    # Selection uses the tuning slice ONLY.
    best = max(out, key=lambda k: out[k]["tune_f1"])
    print(f"  selected nu={best} on the tuning slice "
          f"(tune F1 {out[best]['tune_f1']:.4f} -> test F1 {out[best]['test_f1']:.4f})")
    (REPORTS / f"p2_{view}_ocsvm_nu_sweep.json").write_text(json.dumps({
        "note": ("nu selected on the small labelled tune slice, never on the test "
                 "set. Test columns are reported for transparency only."),
        "grid": list(values), "results": out, "selected_nu": float(best),
    }, indent=2))
    return out, float(best)


def run(views: list[str] | None = None, nu: float | None = None, tune: bool = True) -> dict:
    """The whole One-Class SVM stage. Called by __main__ and by train.py.

    With `tune=True` (the default) each view gets its own `nu`, chosen on that
    view's labelled tuning slice. Pass an explicit `nu` to skip selection.
    """
    views = views or list(VIEWS)
    results = {}
    for view in views:
        print(f"\n{'#' * 62}\n#  One-Class SVM - {view} view\n{'#' * 62}")
        if nu is None and tune:
            print("selecting nu on the labelled tuning slice:")
            _, chosen = nu_sweep(view)
        else:
            chosen = nu if nu is not None else NU
        results[view] = train_view(view, nu=chosen)

    best = max(results, key=lambda v: results[v]["f1"])
    print(f"\nbest view for One-Class SVM: {best} (F1 {results[best]['f1']:.4f})")
    print("\nOne-Class SVM done.")
    return results


def main() -> None:
    ap = argparse.ArgumentParser(description="P2 One-Class SVM trainer")
    ap.add_argument("--view", choices=VIEWS, default=None, help="train one view only")
    ap.add_argument("--nu", type=float, default=None,
                    help="fix nu instead of selecting it on the tuning slice")
    ap.add_argument("--nu-sweep", action="store_true",
                    help="only show the nu sweep table, do not train a final model")
    args = ap.parse_args()

    if args.nu_sweep:
        view = args.view or "windowed"
        print(f"nu sweep - {view} view")
        nu_sweep(view)
        return

    run(views=[args.view] if args.view else None, nu=args.nu)


if __name__ == "__main__":
    main()
