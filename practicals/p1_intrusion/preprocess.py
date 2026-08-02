"""Practical 1 - Intrusion Detection (owner: Yash)
Step 2/4: preprocessing - the split, the scaling, and the class-imbalance work.

`prepare.py` turns the raw capture into a feature table. This module turns that
table into something a model can actually be trained on honestly, and it is a
separate file because every decision here is one an examiner will ask about:

  * **the split** is made once, here, and saved. Both the Random Forest and the
    LSTM are then scored on the *same* held-out rows, so `evaluate.py` compares
    two models rather than two different exams.

  * **the imbalance** is the headline problem of CIC-IDS2017. The Tuesday
    capture is 432,074 benign flows against 5,897 SSH-Patator flows - the attack
    is **1.35%** of traffic. A model that predicts "benign" for every single flow
    scores **98.65% accuracy** and catches nothing. That number is the baseline
    every result in this practical has to beat, and it is why accuracy is never
    quoted alone in the reports.

  * **resampling is applied to the training split only.** Oversampling before
    the split copies (or interpolates) minority rows across the train/test
    boundary, so the test set contains synthetic echoes of training rows and the
    score comes out near-perfect and meaningless. This is the single most common
    way a brute-force detector gets faked, so the split happens first, always.

Four strategies are implemented so `train_rf.py` can measure them instead of
asserting one is best:

    none          train on the raw 1.35% - the "does it even matter" control
    class_weight  no data changes; the loss pays more for missing an attack
    undersample   drop benign rows until the ratio is workable
    smote         synthesise new minority rows by interpolating between
                  neighbouring attack flows

Run:  python -m practicals.p1_intrusion.preprocess
"""
from __future__ import annotations

import json

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.neighbors import NearestNeighbors

from common.paths import FEATURES, REPORTS

DATA = FEATURES / "p1_ssh_bruteforce.parquet"
SPLIT = FEATURES / "p1_split.npz"

TEST_SIZE = 0.3
SEED = 42
SEQ_LEN = 10  # flows per LSTM sequence window


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #
def load_table() -> tuple[pd.DataFrame, np.ndarray, list[str]]:
    """The feature table, its labels, and the model-visible feature names.

    `ctx_*` columns (source IP, timestamp, ...) are carried along for sequence
    building and the dashboard replay, but they are never features - see the
    LEAKY list in prepare.py for why.
    """
    df = pd.read_parquet(DATA)
    feat_names = [c for c in df.columns if c != "label" and not c.startswith("ctx_")]
    y = df["label"].to_numpy()
    return df, y, feat_names


def flow_only_features(feat_names: list[str]) -> list[str]:
    """The raw CIC-IDS2017 columns, minus everything prepare.py engineered.

    Every per-minute rate feature carries a `src_`/`dst_` prefix, so this is the
    ablation set: train on it to find out what the engineered behaviour features
    are actually worth.
    """
    return [c for c in feat_names if not c.startswith(("src_", "dst_"))]


# --------------------------------------------------------------------------- #
# The one shared split
# --------------------------------------------------------------------------- #
def make_split(y: np.ndarray, force: bool = False) -> tuple[np.ndarray, np.ndarray]:
    """Stratified train/test indices, computed once and cached to disk.

    Stratification is not optional here. With a plain random split, a 30% test
    set of a 1.35% positive class can land with a materially different attack
    rate than the training half purely by chance, and every metric shifts with
    it. `stratify=y` pins both halves to the population rate.
    """
    if SPLIT.exists() and not force:
        cached = np.load(SPLIT)
        if len(cached["train"]) + len(cached["test"]) == len(y):
            return cached["train"], cached["test"]

    idx = np.arange(len(y))
    tr, te = train_test_split(idx, test_size=TEST_SIZE, stratify=y, random_state=SEED)
    np.savez_compressed(SPLIT, train=tr, test=te)
    return tr, te


def class_report(y: np.ndarray, title: str) -> dict:
    """Print and return the imbalance of a label vector."""
    n_pos, n_neg = int((y == 1).sum()), int((y == 0).sum())
    pct = 100.0 * n_pos / max(len(y), 1)
    stats = {
        "benign": n_neg,
        "bruteforce": n_pos,
        "attack_pct": round(pct, 4),
        "imbalance_ratio": round(n_neg / max(n_pos, 1), 2),
        # What "predict benign for everything" would score. The number to beat.
        "majority_baseline_accuracy": round(n_neg / max(len(y), 1), 6),
    }
    print(f"  {title:<26} benign={n_neg:>7,}  attack={n_pos:>6,}  "
          f"({pct:5.2f}%, 1:{stats['imbalance_ratio']:.0f})")
    return stats


# --------------------------------------------------------------------------- #
# Imbalance strategies (training split only)
# --------------------------------------------------------------------------- #
def undersample(X: np.ndarray, y: np.ndarray, ratio: float = 3.0, seed: int = SEED):
    """Keep every attack flow, randomly drop benign flows down to `ratio`:1.

    Cheap and it always works, but it throws away real traffic - and the benign
    rows discarded are exactly the odd-looking ones a detector needs to have seen
    to avoid false alarms. Hence the 3:1 floor rather than a 1:1 balance.
    """
    rng = np.random.default_rng(seed)
    pos = np.flatnonzero(y == 1)
    neg = np.flatnonzero(y == 0)
    keep_neg = rng.choice(neg, size=min(len(neg), int(len(pos) * ratio)), replace=False)
    idx = np.concatenate([pos, keep_neg])
    rng.shuffle(idx)
    return X[idx], y[idx]


def smote(X: np.ndarray, y: np.ndarray, k: int = 5, ratio: float = 0.5, seed: int = SEED):
    """SMOTE - synthesise minority rows between real neighbouring attack flows.

    Implemented directly rather than pulled from imbalanced-learn: it is ~15
    lines, it removes a dependency, and the mechanism is the thing being examined.

    For each synthetic sample: pick a real attack flow, pick one of its `k`
    nearest attack neighbours, and place a new point at a random position on the
    line between them. The result is a plausible flow rather than a duplicate,
    which is what stops the tree ensemble from simply memorising the same handful
    of rows repeated 70 times.

    `ratio` is the minority:majority target (0.5 = attacks become a third of the
    training set). Pushing it to 1.0 is possible but distorts the prior far past
    anything a real network produces.
    """
    X = np.asarray(X, dtype=np.float32)
    pos = X[y == 1]
    n_needed = int(len(X[y == 0]) * ratio) - len(pos)
    if n_needed <= 0 or len(pos) <= k:
        return X, y

    rng = np.random.default_rng(seed)
    # +1 because the first neighbour a point finds is always itself.
    nn = NearestNeighbors(n_neighbors=k + 1).fit(pos)
    _, neigh = nn.kneighbors(pos)

    base = rng.integers(0, len(pos), n_needed)
    partner = neigh[base, rng.integers(1, k + 1, n_needed)]
    gap = rng.random((n_needed, 1)).astype(np.float32)
    synth = pos[base] + gap * (pos[partner] - pos[base])

    X_out = np.vstack([X, synth])
    y_out = np.concatenate([y, np.ones(n_needed, dtype=y.dtype)])
    order = rng.permutation(len(X_out))
    return X_out[order], y_out[order]


def resample(X: np.ndarray, y: np.ndarray, strategy: str):
    """Dispatch to a strategy. `none` and `class_weight` leave the data alone.

    `class_weight` is a no-op *here* on purpose: it is not a data transform, it
    is a model argument, and the trainers read `needs_class_weight()` to apply it.
    Keeping both in one enum means the sweep in train_rf.py reads as one list of
    comparable options.
    """
    if strategy in ("none", "class_weight"):
        return X, y
    if strategy == "undersample":
        return undersample(X, y)
    if strategy == "smote":
        return smote(X, y)
    raise ValueError(f"unknown strategy: {strategy}")


def needs_class_weight(strategy: str) -> str | None:
    """The scikit-learn `class_weight` argument matching a strategy."""
    return "balanced_subsample" if strategy == "class_weight" else None


STRATEGIES = ["none", "class_weight", "undersample", "smote"]


# --------------------------------------------------------------------------- #
# Sequences for the LSTM
# --------------------------------------------------------------------------- #
def build_sequences(df: pd.DataFrame, feat_names: list[str], seq_len: int = SEQ_LEN):
    """Group flows by source host, order by time, slice into fixed windows.

    This is what makes the LSTM a different model rather than a slower Random
    Forest: a single flow to port 22 is a login, and there is no such thing as a
    suspicious login. Forty of them from one host inside ninety seconds is an
    attack. The sequence is the evidence.

    A window is labelled malicious if it contains any brute-force flow - the
    detector's job is one alert per attacking session, not per packet.
    """
    df = df.copy()
    df["_ts"] = pd.to_datetime(df["ctx_Timestamp"], errors="coerce", dayfirst=True)
    df = df.sort_values(["ctx_Source_IP", "_ts"])

    seqs, labels = [], []
    for _, grp in df.groupby("ctx_Source_IP", sort=False):
        if len(grp) < seq_len:
            continue
        vals = grp[feat_names].to_numpy(dtype=np.float32)
        lab = grp["label"].to_numpy()
        # Non-overlapping windows keep train/test bleed low: with a stride of 1,
        # neighbouring windows share 9 of 10 flows and the split stops meaning
        # anything.
        for i in range(0, len(grp) - seq_len + 1, seq_len):
            seqs.append(vals[i:i + seq_len])
            labels.append(int(lab[i:i + seq_len].max()))

    return np.stack(seqs), np.array(labels)


# --------------------------------------------------------------------------- #
def main() -> None:
    df, y, feat_names = load_table()
    print(f"{len(df):,} flows x {len(feat_names)} features "
          f"({len(feat_names) - len(flow_only_features(feat_names))} engineered rates)\n")

    print("class balance")
    overall = class_report(y, "full dataset")
    tr, te = make_split(y, force=True)
    train_stats = class_report(y[tr], "train split")
    test_stats = class_report(y[te], "test split")

    # Demonstrate what each strategy does to the training half, on the real
    # feature matrix, so the numbers in the write-up are the numbers used.
    X = df[feat_names].to_numpy(dtype=np.float32)
    print("\nresampling the training split")
    strategies = {}
    for s in STRATEGIES:
        Xr, yr = resample(X[tr], y[tr], s)
        strategies[s] = class_report(yr, s)
        strategies[s]["rows"] = int(len(yr))

    summary = {
        "dataset": "CIC-IDS2017 Tuesday capture (BENIGN vs SSH-Patator)",
        "features": len(feat_names),
        "split": {"test_size": TEST_SIZE, "seed": SEED, "stratified": True},
        "overall": overall,
        "train": train_stats,
        "test": test_stats,
        "strategies": strategies,
        "note": ("Resampling is fitted on the training split only; the test "
                 "split keeps the natural 1.35% attack rate so reported metrics "
                 "reflect real traffic."),
    }
    (REPORTS / "p1_preprocess.json").write_text(json.dumps(summary, indent=2))
    print(f"\nsplit cached to {SPLIT.name}, summary written to p1_preprocess.json")
    print(f"beat-this baseline: predicting 'benign' always scores "
          f"{test_stats['majority_baseline_accuracy']:.4f} accuracy and 0.0000 recall.")


if __name__ == "__main__":
    main()
