"""Practical 1 - Intrusion Detection (owner: Yash)
Step 1/2: turn raw CIC-IDS2017 flow logs into a clean SSH brute-force dataset.

The Tuesday capture contains the SSH-Patator campaign: an attacker hammering
port 22 with credential guesses. We keep BENIGN vs SSH-Patator and drop the
FTP-Patator rows so the task is exactly "normal traffic vs SSH brute force".

Run:  python -m practicals.p1_intrusion.prepare
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from common.paths import CICIDS_BRUTEFORCE, FEATURES, require

# Identifier columns leak the answer (the attacker always has the same IP), so a
# model trained on them scores ~100% and learns nothing transferable. Dropped.
LEAKY = [
    "Flow ID", "Source IP", "Destination IP", "Timestamp",
    "Source Port", "Destination Port",
]

OUT = FEATURES / "p1_ssh_bruteforce.parquet"

SSH_PORT = 22


def load_flows() -> pd.DataFrame:
    """Read the Tuesday capture and normalise the notoriously messy headers."""
    require(CICIDS_BRUTEFORCE, "Expected the CIC-IDS2017 CSV exports in Raw Datasets/cic-ids2017/")
    df = pd.read_csv(CICIDS_BRUTEFORCE, low_memory=False, encoding="latin-1")
    # The published CSVs carry leading spaces on almost every column name.
    df.columns = [c.strip() for c in df.columns]
    return df


def add_rate_features(df: pd.DataFrame) -> pd.DataFrame:
    """Per-minute behaviour of each host - the features the brief actually names.

    A single flow record cannot tell you "how many login attempts per minute" or
    what a host's "IP pattern" looks like; those only exist once you count what a
    host did over a span of time. So each flow is stamped with the minute it
    started in, and every flow inherits a summary of what its source (and its
    destination) did during that same minute.

    Crucially these are *counts of behaviour*, not identity. `src_ssh_per_min`
    says "this host opened 340 SSH connections this minute" - true of any
    attacker on any network, whereas `Source IP == 172.16.0.1` is true of exactly
    one machine in one capture. That is why the counts stay and the addresses go.

    All of it is computable from a live feed with a one-minute buffer, so the
    deployed detector sees the same features as the trained one.
    """
    ts = pd.to_datetime(df["Timestamp"], errors="coerce", dayfirst=True)
    df = df.assign(_minute=ts.dt.floor("1min"))
    # Flows that failed to parse a timestamp would form one giant NaT bucket and
    # poison every count in it, so they get their own throwaway minute each.
    df["_minute"] = df["_minute"].fillna(pd.Timestamp("1970-01-01"))
    df["_is_ssh"] = (pd.to_numeric(df["Destination Port"], errors="coerce") == SSH_PORT)

    src = df.groupby(["Source IP", "_minute"])
    dst = df.groupby(["Destination IP", "_minute"])

    out = pd.DataFrame(index=df.index)

    # --- "number of failed login attempts per minute" -----------------------
    # CIC-IDS2017 ships flows, not auth logs, so no record says "password
    # rejected". The observable equivalent is how many SSH sessions this host
    # opened in the minute: a human logs in once or twice, Patator opens
    # hundreds, because every rejected guess costs it a fresh connection.
    out["src_flows_per_min"] = src["Label"].transform("size")
    out["src_ssh_per_min"] = src["_is_ssh"].transform("sum")
    out["src_ssh_share"] = out["src_ssh_per_min"] / out["src_flows_per_min"]

    # --- "source / destination IP patterns" ---------------------------------
    # Fan-out separates a scanner (many targets) from a brute force (one target,
    # hammered); fan-in catches the victim side of the same event.
    out["src_distinct_dst_per_min"] = src["Destination IP"].transform("nunique")
    out["src_distinct_dport_per_min"] = src["Destination Port"].transform("nunique")
    out["dst_flows_per_min"] = dst["Label"].transform("size")
    out["dst_distinct_src_per_min"] = dst["Source IP"].transform("nunique")
    # One target taking every connection this host makes = focused attack.
    out["src_target_concentration"] = 1.0 / out["src_distinct_dst_per_min"]

    # --- "session duration" in context --------------------------------------
    # Flow Duration is already a column; what it lacks is a baseline. Brute-force
    # sessions are uniformly short and uniformly similar, so the *mean and spread*
    # of a host's session lengths in the minute say more than any single flow.
    dur = pd.to_numeric(df["Flow Duration"], errors="coerce")
    df["_dur"] = dur
    g = df.groupby(["Source IP", "_minute"])["_dur"]
    out["src_mean_duration_per_min"] = g.transform("mean")
    out["src_std_duration_per_min"] = g.transform("std").fillna(0)
    # Near-zero spread over many sessions is a script, not a person.
    out["src_duration_cv"] = (out["src_std_duration_per_min"]
                              / out["src_mean_duration_per_min"].replace(0, np.nan))

    out = out.replace([np.inf, -np.inf], np.nan).fillna(0)
    print(f"engineered {out.shape[1]} per-minute rate features")
    return out


def build() -> pd.DataFrame:
    df = load_flows()
    print(f"loaded {len(df):,} flows, {df.shape[1]} raw columns")

    df = df[df["Label"].isin(["BENIGN", "SSH-Patator"])].copy()
    print(f"kept {len(df):,} flows after dropping FTP-Patator")

    # Built from the identifier columns *before* they are dropped below.
    rates = add_rate_features(df)

    # Keep a copy of the context columns for the dashboard replay before dropping.
    context = df[["Source IP", "Destination IP", "Destination Port", "Timestamp"]].copy()

    df = df.drop(columns=[c for c in LEAKY if c in df.columns])

    y = (df.pop("Label") == "SSH-Patator").astype(int)

    # CIC-IDS2017 encodes divide-by-zero flows as Infinity in Flow Bytes/s.
    # Converted column by column and stored as float32: the models cast to
    # float32 when they train anyway, so keeping float64 here doubles the memory
    # of every intermediate copy for no gain in precision.
    X = pd.DataFrame(
        {c: pd.to_numeric(df[c], errors="coerce").astype(np.float32) for c in df.columns},
        index=df.index,
    )
    del df                                    # the raw capture is no longer needed
    X = X.replace([np.inf, -np.inf], np.nan)

    # The engineered rate columns join on position - both frames still carry the
    # row index of the filtered capture.
    X = pd.concat([X, rates.astype(np.float32)], axis=1)
    del rates

    # Constant columns (e.g. the all-zero bulk-rate features) carry no signal.
    dead = [c for c in X.columns if X[c].nunique(dropna=True) <= 1]
    X = X.drop(columns=dead)
    print(f"dropped {len(dead)} constant columns, {X.shape[1]} features remain")

    X = X.fillna(X.median(numeric_only=True)).fillna(0)

    out = X.copy()
    out["label"] = y.values
    for c in context.columns:
        out[f"ctx_{c.replace(' ', '_')}"] = context[c].values

    print(f"class balance: benign={int((y == 0).sum()):,} bruteforce={int((y == 1).sum()):,} "
          f"({y.mean() * 100:.2f}% attack)")
    return out


def main() -> None:
    out = build()
    out.to_parquet(OUT, index=False)
    print(f"\nwrote {OUT}  ({len(out):,} rows x {out.shape[1]} cols)")


if __name__ == "__main__":
    main()
