"""Practical 2 - Anomaly Identification (owner: Liza)
Step 2/4: preprocessing - the three-way split, the scaler, and the alert budget.

`prepare.py` builds three feature views of the DNS corpus. This module turns any
one of them into something a *one-class* detector can be trained on honestly, and
it is separate because P2's preprocessing problem is genuinely different from
P1's.

**There is no class imbalance to fix here.** Both detectors train on benign
traffic only and never see an attack label, so there is no minority class during
training - which is exactly what makes this a zero-day method. Nothing like SMOTE
or class weighting applies.

What replaces it is a **three-way split**, and getting this right is the whole
integrity of the practical:

    train      benign only            the "normal" profile the model learns
    calibrate  benign only, held out  where the alert threshold is chosen
    tune       small, mixed           where model hyperparameters are chosen
    test       benign + exfiltration  scored once, never looked at before

**The calibration slice** is the part people skip. A one-class model outputs an
anomaly *score*, not a decision - something has to convert that score into
"alert" or "ignore". If you pick that cut-off by trying values until the test F1
peaks, you have fitted the threshold to the answers and the reported number is
fiction. So the threshold is fixed at the 95th percentile of scores on **held-out
benign traffic**: "let 5% of normal traffic through as alerts". That is an
operational decision a SOC can actually make - an alert budget - and it is made
without ever looking at an attack.

**The tuning slice** exists because of an awkward truth about one-class methods
that is worth being able to state plainly: *you cannot tune a hyperparameter
without some labelled anomalies.* The One-Class SVM's `nu` changes its F1 on this
data from 0.75 to 0.98, and nothing in benign-only data tells you which value is
right. The honest options are to leave it at a default and report whatever it
gives, or to admit that a small labelled sample is needed and set one aside. We
do the second: a **small mixed slice, disjoint from the test set**, used only for
choosing hyperparameters. The zero-day claim survives - training still never sees
an attack, and the tuning slice is a few hundred rows, not a training set - but
the practical is no longer pretending that model selection is free.

Run:  python -m practicals.p2_anomaly.preprocess
"""
from __future__ import annotations

import json

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import QuantileTransformer

from common.paths import FEATURES, REPORTS

SEED = 42
N_TRAIN_BENIGN = 40_000     # size of the benign profile
N_TEST_PER_CLASS = 40_000   # balanced evaluation set
N_TUNE_PER_CLASS = 500      # labelled rows per class for hyperparameter choice
TARGET_FPR = 0.05           # the alert budget: 5% of benign traffic may alert

VIEWS = ("windowed", "stateless", "stateful")

# Columns that must never reach a model.
#
# `sld` is the trap. It looks numeric, but it is an *encoding* of the
# second-level domain - mean ~36,000 with a huge tail - so it is an identifier,
# not a measurement. Left in, it swamps every distance calculation and both
# detectors end up splitting on "which domain is this" rather than on behaviour,
# which is the DNS equivalent of P1 training on the attacker's IP address.
EXCLUDE = {
    "sld", "sld_mean", "sld_std", "sld_max", "_sld",
    # Bookkeeping carried for traceability, never modelled.
    "source", "timestamp", "n_queries", "window_seconds",
}

META = ("label", "scenario", "exfil_type")

# The features the brief names by hand: "the number of unique IP addresses and
# domains" and "average and variance of TTL values". They exist at all only
# because prepare.py parses them out of the Python-repr collection columns (see
# COLLECTION_COLS there). Listed here so their worth can be measured rather than
# assumed.
BRIEF_FEATURES = {
    "domains_unique", "queries_per_domain", "domain_diversity",
    "n_distinct_domains", "n_domains_resolved", "n_unique_ttl",
    "n_unique_asn", "n_unique_country", "ttl_mean", "ttl_variance",
}


def load_view(view: str) -> tuple[pd.DataFrame, list[str]]:
    """One feature view plus the list of columns a model is allowed to see."""
    df = pd.read_parquet(FEATURES / f"p2_dns_{view}.parquet")
    feat_names = [c for c in df.columns if c not in META and c not in EXCLUDE]
    return df, feat_names


def make_split(view: str, force: bool = False):
    """Benign-train / benign-calibrate / mixed-tune / mixed-test, cached to disk.

    Note what is *not* here: no stratification of the training set, because the
    training set has only one class by construction. The stratification that
    matters is inside the test set, which is built balanced (equal benign and
    exfiltration) so that accuracy is readable - at 50/50 a coin flip scores 0.50
    and there is nowhere for a lazy model to hide.

    The tune slice is carved out *before* the test set, so the two never overlap.
    """
    cache = FEATURES / f"p2_split_{view}.npz"
    df, feat_names = load_view(view)

    if cache.exists() and not force:
        c = np.load(cache)
        if c["n_rows"] == len(df) and "tune" in c:
            return (df.loc[c["train"]], df.loc[c["calibrate"]], df.loc[c["tune"]],
                    df.loc[c["test"]], feat_names)

    benign = df[df.label == 0]
    exfil = df[df.label == 1]

    benign_train, benign_rest = train_test_split(
        benign, train_size=min(N_TRAIN_BENIGN, int(len(benign) * 0.5)), random_state=SEED
    )
    benign_cal, benign_rest = train_test_split(benign_rest, train_size=0.3, random_state=SEED)

    # A small labelled slice for hyperparameter selection only. Deliberately
    # small - it represents the handful of confirmed incidents a real SOC has,
    # not a training set.
    n_tune = min(N_TUNE_PER_CLASS, len(benign_rest) // 4, len(exfil) // 4)
    benign_tune = benign_rest.sample(n_tune, random_state=SEED)
    exfil_tune = exfil.sample(n_tune, random_state=SEED)
    tune = pd.concat([benign_tune, exfil_tune]).sample(frac=1, random_state=SEED)

    # Everything left over, with the tuning rows removed so nothing leaks.
    benign_pool = benign_rest.drop(index=benign_tune.index)
    exfil_pool = exfil.drop(index=exfil_tune.index)

    benign_test = benign_pool.sample(min(N_TEST_PER_CLASS, len(benign_pool)), random_state=SEED)
    exfil_test = exfil_pool.sample(min(N_TEST_PER_CLASS, len(exfil_pool)), random_state=SEED)
    test = pd.concat([benign_test, exfil_test]).sample(frac=1, random_state=SEED)

    np.savez_compressed(cache, train=benign_train.index.to_numpy(),
                        calibrate=benign_cal.index.to_numpy(),
                        tune=tune.index.to_numpy(),
                        test=test.index.to_numpy(), n_rows=len(df))
    return benign_train, benign_cal, tune, test, feat_names


def describe_split(view: str, train, cal, tune, test, feat_names) -> dict:
    """Print and return the composition of a split."""
    n_ben = int((test.label == 0).sum())
    n_exf = int((test.label == 1).sum())
    print(f"[{view:<9}] train {len(train):>6,} benign | calibrate {len(cal):>6,} benign | "
          f"tune {len(tune):>5,} mixed | test {n_ben:,} benign + {n_exf:,} exfil "
          f"| {len(feat_names)} features")
    return {
        "train_benign": len(train),
        "calibrate_benign": len(cal),
        "tune_mixed": len(tune),
        "test_benign": n_ben,
        "test_exfil": n_exf,
        "features": len(feat_names),
        "brief_features_present": sorted(f for f in feat_names if f in BRIEF_FEATURES),
    }


def fit_scaler(X: pd.DataFrame) -> QuantileTransformer:
    """Rank-map every feature onto a normal distribution.

    `QuantileTransformer`, not `StandardScaler`, and this is a deliberate choice
    worth defending. These features are heavy-tailed counts - query lengths,
    entropies, TTLs - where a handful of extreme benign values sit thousands of
    units from the median. Mean/std scaling keeps that shape: the outliers stay
    outliers, they dominate the RBF kernel and the tree splits, and the "normal"
    region the model learns is smeared across the space.

    Quantile transforming maps each feature by *rank*, so the benign region
    becomes compact and roughly Gaussian regardless of the original scale. A
    one-class detector's whole job is to draw a tight boundary around normal, so
    handing it a compact normal region is not cosmetic - it is the difference
    between a usable boundary and a useless one.

    Fitted on the benign training slice only, then applied unchanged to the
    calibration and test slices.
    """
    return QuantileTransformer(
        output_distribution="normal", n_quantiles=1000, random_state=SEED
    ).fit(X)


def anomaly_score(model, X) -> np.ndarray:
    """Higher = more anomalous, for both detector families.

    scikit-learn's one-class estimators return *higher = more normal*, which is
    the opposite of how everyone reads an "anomaly score", and it silently
    inverts every ROC curve if you get it wrong. Negated once, here.
    """
    fn = getattr(model, "score_samples", None) or model.decision_function
    return -fn(X)


def calibrate_threshold(scores: np.ndarray, target_fpr: float = TARGET_FPR) -> float:
    """The score above which `target_fpr` of BENIGN traffic falls.

    `scores` must come from the calibration slice - benign only, never seen in
    training, never part of the test set.
    """
    return float(np.quantile(scores, 1 - target_fpr))


def main() -> None:
    summary = {
        "dataset": "CIC-Bell-DNS-EXF-2021",
        "approach": ("one-class / unsupervised - trained on benign traffic only, "
                     "so no attack label is used during training and no class "
                     "imbalance handling applies"),
        "alert_budget_fpr": TARGET_FPR,
        "views": {},
    }
    print("four-way split (train and calibrate are BENIGN ONLY)\n")
    for view in VIEWS:
        train, cal, tune, test, feat_names = make_split(view, force=True)
        summary["views"][view] = describe_split(view, train, cal, tune, test, feat_names)

    print(f"\nalert budget: threshold = {(1 - TARGET_FPR) * 100:.0f}th percentile of "
          f"benign calibration scores, i.e. {TARGET_FPR * 100:.0f}% of normal "
          f"traffic is allowed to alert.")
    print("The threshold is never chosen on the test set.")
    print("Hyperparameters are chosen on the small mixed tune slice, also disjoint "
          "from the test set.")

    (REPORTS / "p2_preprocess.json").write_text(json.dumps(summary, indent=2))
    print("\nsummary written to p2_preprocess.json")


if __name__ == "__main__":
    main()
