"""Practical 4 - Insider Threat Detection (owner: Anirud)
Step 2/5: preprocessing - the chronological split, the baselines, and the
imbalance decision.

`prepare.py` turns 16 GB of raw CERT logs into one row per user-day. This module
turns that table into something a classifier can be trained on *honestly*, and it
is separate because P4's preprocessing carries three decisions that decide the
whole result.

**1. The split is chronological, and three-way.**

    train       first 60% of the calendar     what the model learns from
    validation  next 10%                      threshold + hyperparameters
    test        last 30%                      scored once, never tuned on

A random split would be a total leak here: insider campaigns unfold over weeks,
so shuffling puts day 3 of a campaign in train and day 2 in test, and the model
"predicts" an incident it has already been shown. The validation slice exists for
the same reason P2 has a calibration slice - the operating threshold is a choice,
and choosing it by watching test F1 is fitting the answers.

**2. The baselines can leak, and here that is measured rather than assumed.**

The z-score features are the heart of this practical, but `prepare.py` computes
them over each user's *entire* history - including days in the future relative to
the row being scored. That is fine for a static study and wrong for a deployed
detector, which on 12 March only knows about 11 March and earlier.

So this module can rebuild every baseline **causally**: the mean and standard
deviation for a user-day are computed from that user's *strictly prior* days
only, using running sums. Both versions are produced and both are scored, so the
write-up can state what the shortcut was worth instead of hoping it was nothing.

**3. There is a real class imbalance - 0.30%, or 1 malicious day in 334.**

Unlike P2 (which trains on benign only and structurally cannot have imbalance),
P4 is supervised and badly skewed. `class_weight`, undersampling and SMOTE are
all *measured* on the validation slice in `train_logreg.py`; this module just
provides the strategies and the honest baseline to beat - predicting "nobody is
ever an insider", which scores 99.70% accuracy and catches nothing.

Run:  python -m practicals.p4_insider.preprocess
      python -m practicals.p4_insider.preprocess --causal
"""
from __future__ import annotations

import argparse
import json

import numpy as np
import pandas as pd

from common.paths import CERT_ANSWERS, FEATURES, REPORTS

DATA = FEATURES / "p4_user_days.parquet"
SEED = 42

# Calendar fractions. The test slice is the last 30% of the timeline, so every
# test day is strictly later than every training day.
TRAIN_FRAC = 0.60
VAL_FRAC = 0.70   # validation is TRAIN_FRAC..VAL_FRAC

# Never features. `user` and `day` are identifiers; `role` is the peer group
# itself, and letting the model see it would teach it "ITAdmins are suspicious"
# instead of "this person is behaving unlike other ITAdmins".
NON_FEATURES = {"user", "day", "label", "role", "scenario"}

# The behaviours that get a baseline. Same list prepare.py uses, repeated here
# because the causal rebuild has to know which columns to recompute.
BASELINE_COLS = ("logon_after_hours", "usb_connects", "file_events",
                 "http_visits", "email_ext_recipients", "http_cloud_sites",
                 "logon_off_own_pc", "file_off_own_pc")


# --------------------------------------------------------------------------
# Ground-truth scenario tags
# --------------------------------------------------------------------------

def load_scenarios() -> pd.DataFrame:
    """Which of the three planted scenarios each malicious user-day belongs to.

    `prepare.py` only records *whether* a user-day is malicious, because that is
    all the model needs. Evaluation wants more: scenario 1 (after-hours +
    wikileaks), scenario 2 (job hunting + thumb drive) and scenario 3 (keylogger
    + account hijack) are different behaviours, and a detector can easily be
    good at one and blind to another.

    Reading the answer keys costs a fraction of a second, so the tags are
    derived here rather than forcing a 25-minute re-run of `prepare.py`.
    """
    rows = []
    for scen_dir in sorted(CERT_ANSWERS.glob("r4.2-*")):
        scenario = int(scen_dir.name.rsplit("-", 1)[1])
        for csv in scen_dir.glob("*.csv"):
            df = pd.read_csv(csv, header=None, usecols=[2, 3],
                             names=["date", "user"], on_bad_lines="skip")
            day = pd.to_datetime(df["date"], format="%m/%d/%Y %H:%M:%S",
                                 errors="coerce").dt.normalize()
            rows.append(pd.DataFrame({"user": df["user"], "day": day,
                                      "scenario": scenario}))
    out = pd.concat(rows).dropna().drop_duplicates(["user", "day"])
    return out.reset_index(drop=True)


# --------------------------------------------------------------------------
# Causal (past-only) baselines
# --------------------------------------------------------------------------

def _causal_z(df: pd.DataFrame, key: str, col: str) -> pd.Series:
    """Z-score of `col` against the *prior* rows sharing the same `key`.

    Written with running sums rather than `expanding()` because it has to run
    over 330,285 rows x 8 behaviours twice, and because the arithmetic makes the
    "past only" claim checkable by eye:

        n     = how many earlier rows this group has  (cumcount, 0-based)
        sum   = cumulative sum MINUS the current value
        sumsq = the same for squares

    Subtracting the current value is what excludes today from its own baseline.
    A day cannot be surprising relative to a mean it helped compute.

    The first two days of any group have no usable history (no variance from one
    point), so they score 0 - "nothing known yet, not suspicious". That is the
    correct cold-start behaviour: a new joiner should not be alerted on for
    lacking a baseline.
    """
    g = df.groupby(key, sort=False)[col]
    n = df.groupby(key, sort=False).cumcount()          # prior-row count
    prior_sum = g.cumsum() - df[col]
    prior_sumsq = g.transform(lambda s: (s ** 2).cumsum()) - df[col] ** 2

    with np.errstate(invalid="ignore", divide="ignore"):
        mean = prior_sum / n
        var = prior_sumsq / n - mean ** 2
        # Floating-point subtraction of two large sums can go slightly negative
        # on a genuinely constant series; clamp before the square root.
        std = np.sqrt(var.clip(lower=0))
        z = (df[col] - mean) / std.replace(0, np.nan)

    return z.where(n >= 2, 0.0).replace([np.inf, -np.inf], 0.0).fillna(0.0)


def add_causal_baselines(df: pd.DataFrame) -> pd.DataFrame:
    """Replace every `z_*`, `zrole_*` and `role_drift*` with a past-only version.

    The columns keep their names so the two feature sets are drop-in
    comparable - only the way the baseline was computed changes.
    """
    df = df.sort_values(["day", "user"]).reset_index(drop=True)

    for col in BASELINE_COLS:
        df[f"z_{col}"] = _causal_z(df, "user", col)

    if "role" in df.columns:
        for col in BASELINE_COLS:
            df[f"zrole_{col}"] = _causal_z(df, "role", col)

        # role_drift asks "how far is this person's *habitual* behaviour from
        # their role's?", so both terms are running means over prior days.
        drift = []
        for col in BASELINE_COLS:
            nu = df.groupby("user", sort=False).cumcount()
            nr = df.groupby("role", sort=False).cumcount()
            u_sum = df.groupby("user", sort=False)[col].cumsum() - df[col]
            r_sum = df.groupby("role", sort=False)[col].cumsum() - df[col]
            r_sq = (df.groupby("role", sort=False)[col]
                    .transform(lambda s: (s ** 2).cumsum()) - df[col] ** 2)
            with np.errstate(invalid="ignore", divide="ignore"):
                u_mean, r_mean = u_sum / nu, r_sum / nr
                r_std = np.sqrt((r_sq / nr - r_mean ** 2).clip(lower=0))
                d = (u_mean - r_mean) / r_std.replace(0, np.nan)
            drift.append(d.where((nu >= 2) & (nr >= 2), 0.0)
                         .replace([np.inf, -np.inf], 0.0).fillna(0.0).abs())

        D = pd.concat(drift, axis=1)
        df["role_drift"] = D.mean(axis=1)
        df["role_drift_max"] = D.max(axis=1)

    return df


# --------------------------------------------------------------------------
# Loading and splitting
# --------------------------------------------------------------------------

def load(causal: bool = False) -> pd.DataFrame:
    """The user-day table, sorted by date, with scenario tags attached."""
    df = pd.read_parquet(DATA)
    if causal:
        df = add_causal_baselines(df)
    df = df.sort_values(["day", "user"]).reset_index(drop=True)
    df = df.merge(load_scenarios(), on=["user", "day"], how="left")
    df["scenario"] = df["scenario"].fillna(0).astype(int)
    return df


def feature_names(df: pd.DataFrame) -> list[str]:
    return [c for c in df.columns if c not in NON_FEATURES]


def split(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Chronological train / validation / test.

    Cut points are quantiles of the *day* column, so the slices are contiguous
    stretches of calendar rather than random samples. Every validation day is
    later than every training day, and every test day later than both.
    """
    t_cut = df["day"].quantile(TRAIN_FRAC)
    v_cut = df["day"].quantile(VAL_FRAC)
    tr = df[df["day"] <= t_cut]
    va = df[(df["day"] > t_cut) & (df["day"] <= v_cut)]
    te = df[df["day"] > v_cut]
    return tr, va, te


def matrices(tr, va, te, feats):
    """Feature matrices and label vectors, as float64 numpy."""
    def X(d):
        return d[feats].to_numpy(np.float64)
    return (X(tr), tr["label"].to_numpy(), X(va), va["label"].to_numpy(),
            X(te), te["label"].to_numpy())


# --------------------------------------------------------------------------
# Imbalance strategies
# --------------------------------------------------------------------------

def undersample(X: np.ndarray, y: np.ndarray, ratio: int = 10, seed: int = SEED):
    """Keep every insider day and `ratio` benign days per insider day.

    The cheapest imbalance fix and the one with an obvious cost: throwing away
    97% of the benign days also throws away most of the *variety* of normal
    behaviour, which is the thing the model needs to know in order not to alert
    on it.
    """
    rng = np.random.default_rng(seed)
    pos = np.flatnonzero(y == 1)
    neg = np.flatnonzero(y == 0)
    keep = rng.choice(neg, size=min(len(neg), ratio * len(pos)), replace=False)
    idx = np.concatenate([pos, keep])
    rng.shuffle(idx)
    return X[idx], y[idx]


def smote(X: np.ndarray, y: np.ndarray, k: int = 5, seed: int = SEED):
    """Synthetic Minority Over-sampling: interpolate new insider days.

    For each malicious user-day, find its `k` nearest malicious neighbours, pick
    one, and create a new point somewhere on the line between them. Repeat until
    the classes are balanced.

    Hand-written because `imbalanced-learn` is not installed - the same
    implementation P1 uses, so the two practicals are comparable.

    **The reason to be suspicious of it here** is what "the line between two
    insider days" means in this feature space. Interpolating between a
    scenario-1 day (after-hours logon, wikileaks upload) and a scenario-3 day
    (keylogger download, mass email) invents an employee who did a bit of both -
    a person who never existed and whose behaviour no scenario produces. P1's
    flows are physical measurements where interpolation is at least meaningful;
    a user-day is a mixture of three unrelated storylines. Measured anyway in
    `train_logreg.py` rather than dismissed.
    """
    rng = np.random.default_rng(seed)
    pos = X[y == 1]
    n_needed = int((y == 0).sum() - (y == 1).sum())
    if len(pos) < 2 or n_needed <= 0:
        return X, y

    # Pairwise distances among the minority class only - a few hundred rows, so
    # the full matrix is small even though the dataset is not.
    d = np.linalg.norm(pos[:, None, :] - pos[None, :, :], axis=2)
    np.fill_diagonal(d, np.inf)
    nn = np.argsort(d, axis=1)[:, :min(k, len(pos) - 1)]

    base = rng.integers(0, len(pos), n_needed)
    mate = nn[base, rng.integers(0, nn.shape[1], n_needed)]
    gap = rng.random((n_needed, 1))
    synth = pos[base] + gap * (pos[mate] - pos[base])

    return np.vstack([X, synth]), np.concatenate([y, np.ones(n_needed, int)])


STRATEGIES = ("none", "class_weight", "undersample", "smote")


def apply_strategy(name: str, X: np.ndarray, y: np.ndarray):
    """Returns (X, y, class_weight) for one imbalance strategy."""
    if name == "class_weight":
        return X, y, "balanced"
    if name == "undersample":
        return (*undersample(X, y), None)
    if name == "smote":
        return (*smote(X, y), None)
    return X, y, None


# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------

def describe(tr, va, te, feats) -> dict:
    def part(d, name):
        n_bad = int(d["label"].sum())
        return {
            "slice": name,
            "user_days": len(d),
            "malicious_user_days": n_bad,
            "positive_rate": round(n_bad / max(len(d), 1), 6),
            "insider_users": int(d[d.label == 1]["user"].nunique()),
            "from": str(d["day"].min().date()),
            "to": str(d["day"].max().date()),
        }

    parts = [part(tr, "train"), part(va, "validation"), part(te, "test")]
    print(f"{'slice':<11}{'user-days':>11}{'malicious':>11}{'rate':>9}"
          f"{'insiders':>10}  window")
    for p in parts:
        print(f"{p['slice']:<11}{p['user_days']:>11,}{p['malicious_user_days']:>11,}"
              f"{p['positive_rate']:>9.4%}{p['insider_users']:>10}  "
              f"{p['from']} -> {p['to']}")

    n_bad = int(tr["label"].sum()) + int(va["label"].sum()) + int(te["label"].sum())
    total = len(tr) + len(va) + len(te)
    majority = 1 - n_bad / total

    print(f"\nfeatures used: {len(feats)}")
    print(f"class balance: {n_bad:,} malicious of {total:,} user-days "
          f"= 1 in {round(total / max(n_bad, 1))}")
    print(f"\nthe baseline to beat: predicting 'nobody is ever an insider' scores "
          f"{majority:.4%} accuracy\nand catches zero insiders. This is why "
          f"accuracy is reported but never quoted for P4.")

    return {
        "splits": parts,
        "n_features": len(feats),
        "features": feats,
        "positive_rate_overall": round(n_bad / total, 6),
        "imbalance_ratio": f"1:{round(total / max(n_bad, 1))}",
        "majority_class_accuracy": round(majority, 6),
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="P4 preprocessing")
    ap.add_argument("--causal", action="store_true",
                    help="rebuild baselines from strictly prior days only")
    args = ap.parse_args()

    print("=" * 68)
    print(f"  P4 preprocessing - chronological split"
          f"{'  (CAUSAL baselines)' if args.causal else ''}")
    print("=" * 68)

    df = load(causal=args.causal)
    feats = feature_names(df)
    tr, va, te = split(df)
    summary = describe(tr, va, te, feats)
    summary["baselines"] = "causal (past-only)" if args.causal else "full-period"
    summary["split"] = "chronological 60 / 10 / 30"
    summary["imbalance_strategies_available"] = list(STRATEGIES)

    scen = df[df.label == 1].groupby("scenario").agg(
        malicious_user_days=("label", "size"), users=("user", "nunique"))
    print("\nground truth by planted scenario:")
    print(scen.to_string())
    summary["scenarios"] = scen.reset_index().to_dict("records")

    (REPORTS / "p4_preprocess.json").write_text(json.dumps(summary, indent=2))
    print("\nwrote artifacts/reports/p4_preprocess.json")


if __name__ == "__main__":
    main()
