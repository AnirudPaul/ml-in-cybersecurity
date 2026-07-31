"""Practical 2 - Anomaly Identification (owner: Liza)
Step 1/2: assemble the CIC-Bell-DNS-EXF-2021 corpus into two feature views.

DNS tunnelling hides stolen bytes inside subdomain labels, so a compromised
server "asks" thousands of nonsense hostnames. The dataset gives two angles:

  stateless - one row per DNS query: length, entropy, character mix of the name.
              This is the "lexical properties of domain names" view.
  stateful  - one row per resolver record: unique IPs, distinct domains/NS,
              TTL mean and variance. This is the "unique IPs + TTL" view.

Both are kept because the practical brief names features from each.

Run:  python -m practicals.p2_anomaly.prepare
"""
from __future__ import annotations

import ast

import numpy as np
import pandas as pd

from common.paths import (
    DNS_EXF_BENIGN,
    DNS_EXF_HEAVY,
    DNS_EXF_LIGHT,
    FEATURES,
    require,
)

# Non-numeric / identifier columns that must not reach the model.
DROP = {"timestamp", "rr", "rr_type", "rr_name"}

# --------------------------------------------------------------------------- #
# The brief's "number of unique IP addresses and domains" columns
# --------------------------------------------------------------------------- #
# These arrive as *Python reprs of collections*, not numbers:
#
#     distinct_ip       "set()"
#     distinct_domains  "{'172.217.1.174': {'google.com'}}"
#     unique_ttl        "[1, 1, 1, 1, 1, 1]"
#     unique_asn        "{'AS15169'}"
#
# Running `pd.to_numeric` over them turns every value into NaN, which then gets
# median-filled into a single constant - which is exactly why these columns
# looked "constant and useless" and were written off. They are not useless; they
# just have to be parsed as collections and counted. This is the brief's first
# named P2 feature, so it is worth doing properly.
#
# Each entry maps a column to what counting it means.
COLLECTION_COLS = {
    "distinct_ip": "size",          # how many resolved IPs
    "distinct_domains": "keys",     # how many IPs have domains attached
    "unique_ttl": "size",           # how many TTL observations
    "unique_asn": "size",           # how many distinct ASNs
    "unique_country": "size",       # how many distinct countries
}


def _count_collection(value, mode: str) -> int:
    """Turn "{'AS15169'}" into 1, "set()" into 0, "[1, 1, 1]" into 3.

    `mode="keys"` counts a dict's keys; `mode="values"` counts everything nested
    inside it. Anything unparseable counts as 0 rather than raising - a handful
    of rows carry truncated text.
    """
    if not isinstance(value, str):
        return 0
    try:
        obj = ast.literal_eval(value)
    except (ValueError, SyntaxError):
        return 0
    if isinstance(obj, dict):
        if mode == "values":
            return sum(len(v) if hasattr(v, "__len__") else 1 for v in obj.values())
        return len(obj)
    if hasattr(obj, "__len__"):
        return len(obj)
    return 0


def parse_collections(df: pd.DataFrame) -> pd.DataFrame:
    """Replace each collection column with an `n_<name>` count column."""
    for col, mode in COLLECTION_COLS.items():
        if col not in df.columns:
            continue
        df[f"n_{col}"] = df[col].apply(_count_collection, mode=mode)
        if col == "distinct_domains":
            # Also count the domains themselves, not just the IPs holding them.
            df["n_domains_resolved"] = df[col].apply(_count_collection, mode="values")
        df = df.drop(columns=[col])
    return df


def _read_dir(folder, kind: str, label: int, scenario: str) -> list[pd.DataFrame]:
    """Read every `<kind>_features-*.csv` in a folder and tag it."""
    frames = []
    if not folder.exists():
        return frames
    for path in sorted(folder.glob(f"{kind}_features-*.csv")):
        df = pd.read_csv(path, low_memory=False)
        df["label"] = label
        df["scenario"] = scenario
        # File name encodes what was exfiltrated: ..._features-heavy_audio.pcap.csv
        stem = path.stem.split("-", 1)[-1].replace(".pcap", "")
        df["exfil_type"] = stem.split("_")[-1] if label == 1 else "benign"
        # Track the origin capture so windowing never merges two pcaps.
        df["source"] = path.stem
        frames.append(df)
        print(f"  {path.parent.name}/{path.name}: {len(df):,} rows")
    return frames


def build(kind: str) -> pd.DataFrame:
    print(f"\n--- building {kind} view ---")
    frames = []
    # Pure-benign captures: the "normal behaviour" the one-class models learn.
    frames += _read_dir(DNS_EXF_BENIGN, kind, 0, "benign")
    # Benign traffic recorded alongside each attack, plus the attacks themselves.
    frames += _read_dir(DNS_EXF_LIGHT / "Benign", kind, 0, "light")
    frames += _read_dir(DNS_EXF_LIGHT / "Attacks", kind, 1, "light")
    frames += _read_dir(DNS_EXF_HEAVY / "Benign", kind, 0, "heavy")
    frames += _read_dir(DNS_EXF_HEAVY / "Attacks", kind, 1, "heavy")

    if not frames:
        raise FileNotFoundError(f"No {kind} CSVs found under {DNS_EXF_BENIGN.parent}")

    df = pd.concat(frames, ignore_index=True)

    # Must happen before the numeric coercion below, which would destroy them.
    df = parse_collections(df)

    # `sld` is the second-level domain as text. It is kept out of the model (it
    # is an identifier, not a measurement) but carried through so the windowed
    # view can count how many distinct domains a window touches.
    if "sld" in df.columns:
        df["_sld"] = df["sld"].astype(str)

    meta = df[["label", "scenario", "exfil_type", "source"]].copy()
    if "_sld" in df.columns:
        meta["_sld"] = df["_sld"]
    if "timestamp" in df.columns:
        meta["timestamp"] = df["timestamp"]
    feats = df.drop(columns=[c for c in df.columns if c in DROP or c in meta.columns],
                    errors="ignore")
    feats = feats.apply(pd.to_numeric, errors="coerce")

    # Some entropy/ratio columns divide by zero-length labels and land on inf.
    feats = feats.replace([np.inf, -np.inf], np.nan)

    # A handful of rows carry malformed numeric fields; median-fill keeps them.
    feats = feats.fillna(feats.median(numeric_only=True)).fillna(0)

    # Guard against absurd outliers that would dominate StandardScaler.
    feats = feats.clip(lower=-1e12, upper=1e12)

    dead = [c for c in feats.columns if feats[c].nunique() <= 1]
    if dead:
        feats = feats.drop(columns=dead)
        print(f"  dropped {len(dead)} constant columns: {dead}")

    out = pd.concat([feats.reset_index(drop=True), meta.reset_index(drop=True)], axis=1)
    print(f"  -> {len(out):,} rows x {feats.shape[1]} features "
          f"(benign={int((out.label == 0).sum()):,}, exfil={int((out.label == 1).sum()):,})")
    return out


WINDOW = 50  # consecutive queries per behavioural window


def build_windows(stateless: pd.DataFrame) -> pd.DataFrame:
    """Aggregate consecutive queries from one host into behavioural windows.

    A single DNS query is a weak signal - plenty of legitimate hostnames are long
    and random-looking (CDNs, cloud storage). Exfiltration only becomes obvious in
    aggregate: *sustained* runs of long, high-entropy, numeric-heavy subdomains at
    high query rate. Windowing is what turns a ~0.80 AUC problem into a separable
    one, and it produces exactly the "average / variance" features the brief asks for.
    """
    print(f"\n--- building windowed view ({WINDOW} queries per window) ---")
    feat_cols = [c for c in stateless.columns
                 if c not in ("label", "scenario", "exfil_type", "source",
                              "timestamp", "_sld")]

    df = stateless.copy()
    df["_ts"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df = df.sort_values(["source", "_ts"])
    # Windows never span two capture files.
    df["_win"] = df.groupby("source").cumcount() // WINDOW

    grouped = df.groupby(["source", "_win"])

    agg = grouped[feat_cols].agg(["mean", "std", "max"])
    agg.columns = [f"{c}_{s}" for c, s in agg.columns]

    agg_spec = dict(
        label=("label", "max"),
        scenario=("scenario", "first"),
        exfil_type=("exfil_type", "first"),
        n_queries=("label", "size"),
        t_start=("_ts", "min"),
        t_end=("_ts", "max"),
    )
    # --- "the number of unique ... domains" from the brief -------------------
    # This is the one place the count is genuinely meaningful. A DNS tunnel keeps
    # hammering ONE registered domain with thousands of different subdomains, so
    # across 50 consecutive queries it touches very few distinct domains while
    # normal browsing touches many. The ratio is the sharper form of it.
    if "_sld" in stateless.columns:
        agg_spec["domains_unique"] = ("_sld", "nunique")

    meta = grouped.agg(**agg_spec)

    out = agg.join(meta).reset_index(drop=True)

    # Query rate is the single most operationally meaningful signal: a tunnel has
    # to push thousands of lookups to move a file.
    span = (out["t_end"] - out["t_start"]).dt.total_seconds()
    out["queries_per_second"] = out["n_queries"] / span.replace(0, np.nan)
    out["window_seconds"] = span

    if "domains_unique" in out.columns:
        # Queries per distinct domain. ~1 means every lookup went somewhere new
        # (normal browsing); a large value means one domain is being hammered,
        # which is the shape of a tunnel.
        out["queries_per_domain"] = out["n_queries"] / out["domains_unique"].replace(0, np.nan)
        # Same idea expressed as a share, which is scale-free.
        out["domain_diversity"] = out["domains_unique"] / out["n_queries"]

    out = out.drop(columns=["t_start", "t_end"])
    out = out.replace([np.inf, -np.inf], np.nan)
    num = out.select_dtypes(include=[np.number]).columns
    out[num] = out[num].fillna(out[num].median()).fillna(0)

    # Drop partial trailing windows so every row summarises the same span.
    out = out[out["n_queries"] >= WINDOW * 0.8]

    n_feat = len([c for c in out.columns
                  if c not in ("label", "scenario", "exfil_type", "n_queries")])
    print(f"  -> {len(out):,} windows x {n_feat} features "
          f"(benign={int((out.label == 0).sum()):,}, exfil={int((out.label == 1).sum()):,})")
    return out


def main() -> None:
    require(DNS_EXF_BENIGN, "Expected CICBellEXFDNS2021/CSV/ in Raw Datasets/")
    views = {}
    for kind in ("stateless", "stateful"):
        out = build(kind)
        views[kind] = out
        path = FEATURES / f"p2_dns_{kind}.parquet"
        # `_sld` is the raw domain string. It is needed in memory to count
        # distinct domains per window, but it is an identifier, not a feature -
        # written to the parquet it would be picked up as a model input.
        out.drop(columns=["_sld"], errors="ignore").to_parquet(path, index=False)
        print(f"  wrote {path}")

    windowed = build_windows(views["stateless"])
    path = FEATURES / "p2_dns_windowed.parquet"
    windowed.to_parquet(path, index=False)
    print(f"  wrote {path}")


if __name__ == "__main__":
    main()
