"""Practical 4 - Insider Threat Detection (owner: Anirud)
Step 1/2: collapse the CERT r4.2 activity logs into one row per user-day.

The unit of analysis is a **user-day**, because that is the unit an investigator
works with: "what did this employee do on this date?" Each row is a behavioural
summary; the label says whether that user-day is part of a known insider incident.

Ground truth comes from `answers/r4.2-{1,2,3}/`, which lists the exact malicious
events for each of the 70 planted insiders across three scenarios.

The HTTP log is 14.5 GB, so it is streamed in chunks and reduced on the fly - the
full file is never held in memory.

Run:  python -m practicals.p4_insider.prepare
"""
from __future__ import annotations

import re

import numpy as np
import pandas as pd

from common.paths import (
    CERT_ANSWERS,
    CERT_DEVICE,
    CERT_EMAIL,
    CERT_FILE,
    CERT_HTTP,
    CERT_LDAP,
    CERT_LOGON,
    FEATURES,
    require,
)

# Rows read at a time. A chunk is a real DataFrame in memory, and the HTTP log's
# `url` column is long free text, so 2,000,000 rows was several GB per chunk on
# its own. 400,000 keeps each chunk well under a gigabyte; the totals come out
# identical because every chunk is reduced to per-user-day counts before the next
# one is read.
CHUNK = 400_000

# Partial results are folded together once this many are waiting, so the list of
# pending chunk summaries can never grow with the size of the file.
FOLD_EVERY = 8

# Domains that map onto the planted scenarios: data-leak sites, cloud storage
# used for exfiltration, and job boards (a strong resignation signal).
LEAK_SITES = ("wikileaks.org",)
CLOUD_SITES = ("dropbox.com", "drive.google.com", "box.com", "mega.")
JOB_SITES = ("job-hunt.org", "careerbuilder.com", "indeed.com", "monster.com",
             "simplyhired.com", "linkedin.com", "craigslist.org", "hotjobs")
HACK_SITES = ("keylogger", "wikileaks", "actualkeylogger", "spectorsoft",
              "relytec", "refog", "kidlogger")


def _day(series: pd.Series) -> pd.Series:
    return pd.to_datetime(series, format="%m/%d/%Y %H:%M:%S", errors="coerce")


_OWN_PC: pd.Series | None = None


def own_pc() -> pd.Series:
    """Each user's own machine = the PC they log into most often.

    The brief asks for "failed access attempts to restricted folders". CERT r4.2
    has no such record - nothing in the logs marks an action as *denied*, so a
    literal count of failures cannot be computed from this dataset (see
    docs/P4_INSIDER_ANIRUD.md §4).

    The closest observable behaviour is a user operating somewhere they normally
    do not: logging into, copying files from, or plugging a USB stick into a
    machine that is not theirs. In the planted scenarios that is exactly how the
    insider reaches material they have no business touching, so this stands in
    for the "reaching outside your own scope" signal the brief is after.
    """
    global _OWN_PC
    if _OWN_PC is None:
        df = pd.read_csv(CERT_LOGON, usecols=["user", "pc"])
        # mode() per user is the machine they sit at every day.
        _OWN_PC = df.groupby("user")["pc"].agg(lambda s: s.value_counts().idxmax())
        print(f"resolved home PC for {len(_OWN_PC):,} users")
    return _OWN_PC


def _off_own_pc(df: pd.DataFrame) -> pd.Series:
    """True where an event happened on a machine that is not the user's own."""
    return df["pc"] != df["user"].map(own_pc())


def load_labels() -> set[tuple[str, pd.Timestamp]]:
    """Every (user, date) pair that the answer key marks as malicious."""
    require(CERT_ANSWERS, "Expected CERT Database/answers/")
    bad: set[tuple[str, pd.Timestamp]] = set()
    users: set[str] = set()

    for scen_dir in sorted(CERT_ANSWERS.glob("r4.2-*")):
        for csv in scen_dir.glob("*.csv"):
            # Answer rows are: <logtype>,<id>,<date>,<user>,<pc>,...
            df = pd.read_csv(csv, header=None, usecols=[0, 2, 3],
                             names=["logtype", "date", "user"], on_bad_lines="skip")
            ts = _day(df["date"])
            for u, d in zip(df["user"], ts.dt.normalize()):
                if pd.notna(d):
                    bad.add((u, d))
                    users.add(u)

    print(f"ground truth: {len(users)} insider users, {len(bad):,} malicious user-days")
    return bad


def agg_logon() -> pd.DataFrame:
    print("reading logon.csv ...")
    df = pd.read_csv(CERT_LOGON)
    ts = _day(df["date"])
    df["day"] = ts.dt.normalize()
    df["hour"] = ts.dt.hour
    df["weekend"] = ts.dt.dayofweek >= 5
    # "After hours" = outside 07:00-19:00. Scenario 1 hinges on this.
    df["after_hours"] = (df["hour"] < 7) | (df["hour"] >= 19)

    on = df[df["activity"] == "Logon"].copy()
    on["off_own_pc"] = _off_own_pc(on)
    g = on.groupby(["user", "day"])
    out = pd.DataFrame({
        "logon_count": g.size(),
        "logon_after_hours": g["after_hours"].sum(),
        "logon_off_own_pc": g["off_own_pc"].sum(),
        "logon_distinct_pcs": g["pc"].nunique(),
        "logon_first_hour": g["hour"].min(),
        "logon_last_hour": g["hour"].max(),
        "is_weekend": g["weekend"].max().astype(int),
    })
    return out


def agg_device() -> pd.DataFrame:
    print("reading device.csv ...")
    df = pd.read_csv(CERT_DEVICE)
    ts = _day(df["date"])
    df["day"] = ts.dt.normalize()
    df["after_hours"] = (ts.dt.hour < 7) | (ts.dt.hour >= 19)

    con = df[df["activity"] == "Connect"].copy()
    con["off_own_pc"] = _off_own_pc(con)
    g = con.groupby(["user", "day"])
    return pd.DataFrame({
        "usb_connects": g.size(),
        "usb_after_hours": g["after_hours"].sum(),
        "usb_off_own_pc": g["off_own_pc"].sum(),
        "usb_distinct_pcs": g["pc"].nunique(),
    })


def agg_file() -> pd.DataFrame:
    print("reading file.csv ...")
    df = pd.read_csv(CERT_FILE, usecols=["date", "user", "pc", "filename"])
    ts = _day(df["date"])
    df["day"] = ts.dt.normalize()
    df["after_hours"] = (ts.dt.hour < 7) | (ts.dt.hour >= 19)
    df["ext"] = df["filename"].str.rsplit(".", n=1).str[-1].str.lower()
    # In r4.2 every file event is a copy to removable media.
    df["is_doc"] = df["ext"].isin(["doc", "docx", "pdf", "txt"])
    df["is_exe"] = df["ext"] == "exe"
    df["off_own_pc"] = _off_own_pc(df)

    g = df.groupby(["user", "day"])
    return pd.DataFrame({
        "file_events": g.size(),
        "file_after_hours": g["after_hours"].sum(),
        "file_off_own_pc": g["off_own_pc"].sum(),
        "file_distinct_ext": g["ext"].nunique(),
        "file_docs": g["is_doc"].sum(),
        "file_exe": g["is_exe"].sum(),
    })


def _fold(parts: list[pd.DataFrame]) -> list[pd.DataFrame]:
    """Collapse the pending chunk summaries into one.

    Every summary is already indexed by (user, day), so adding them together is
    just a grouped sum. Doing this as we go means memory tracks the number of
    *users* - a few thousand rows - instead of the number of chunks read.
    """
    if len(parts) <= 1:
        return parts
    return [pd.concat(parts).groupby(level=[0, 1]).sum()]


def agg_email() -> pd.DataFrame:
    print("reading email.csv (1.3 GB, chunked) ...")
    parts: list[pd.DataFrame] = []
    for chunk in pd.read_csv(CERT_EMAIL, usecols=["date", "user", "to", "cc", "bcc", "size", "attachments"],
                             chunksize=CHUNK):
        ts = _day(chunk["date"])
        chunk["day"] = ts.dt.normalize()
        recips = (chunk["to"].fillna("") + ";" + chunk["cc"].fillna("") + ";" + chunk["bcc"].fillna(""))
        # Mail leaving the company domain is the scenario-4 exfiltration channel.
        # Counted without a Python loop: every address contains exactly one "@",
        # so "@" occurrences are the recipient count, and "dtaa.com" occurrences
        # are the internal ones. The difference is how many were outsiders.
        n_recipients = recips.str.count("@")
        n_internal = recips.str.count("dtaa.com")
        chunk["n_external"] = (n_recipients - n_internal).clip(lower=0)
        chunk["has_external"] = (chunk["n_external"] > 0).astype(int)
        g = chunk.groupby(["user", "day"])
        parts.append(pd.DataFrame({
            "email_count": g.size(),
            "email_external": g["has_external"].sum(),
            "email_ext_recipients": g["n_external"].sum(),
            "email_bytes": g["size"].sum(),
            "email_attachments": g["attachments"].sum(),
        }))
        if len(parts) >= FOLD_EVERY:
            parts = _fold(parts)
    return _fold(parts)[0]


def agg_http() -> pd.DataFrame:
    print(f"streaming http.csv (14.5 GB) in {CHUNK:,}-row chunks ...")
    parts = []
    rows = 0
    for i, chunk in enumerate(pd.read_csv(CERT_HTTP, usecols=["date", "user", "url"],
                                          chunksize=CHUNK, on_bad_lines="skip"), 1):
        ts = _day(chunk["date"])
        chunk["day"] = ts.dt.normalize()
        chunk["after_hours"] = (ts.dt.hour < 7) | (ts.dt.hour >= 19)
        url = chunk["url"].str.lower().fillna("")

        chunk["leak"] = url.str.contains("|".join(LEAK_SITES), regex=True)
        chunk["cloud"] = url.str.contains("|".join(map(re.escape, CLOUD_SITES)), regex=True)
        chunk["job"] = url.str.contains("|".join(map(re.escape, JOB_SITES)), regex=True)
        chunk["hack"] = url.str.contains("|".join(HACK_SITES), regex=True)

        g = chunk.groupby(["user", "day"])
        parts.append(pd.DataFrame({
            "http_visits": g.size(),
            "http_after_hours": g["after_hours"].sum(),
            "http_leak_sites": g["leak"].sum(),
            "http_cloud_sites": g["cloud"].sum(),
            "http_job_sites": g["job"].sum(),
            "http_hack_sites": g["hack"].sum(),
        }))
        rows += len(chunk)
        # The chunk itself is the only large object alive here; drop it before
        # the next read so two chunks are never resident at the same time.
        del chunk, ts, url
        if i % 20 == 0:
            print(f"  chunk {i}: {rows:,} rows processed")

        # Keep memory flat by folding partial results together as we go.
        if len(parts) >= FOLD_EVERY:
            parts = _fold(parts)

    return _fold(parts)[0]


def load_roles() -> pd.DataFrame:
    """Latest known role per user - context for 'HR employee reads R&D files'."""
    files = sorted(CERT_LDAP.glob("*.csv"))
    if not files:
        return pd.DataFrame()
    df = pd.read_csv(files[-1])
    col = "user_id" if "user_id" in df.columns else df.columns[1]
    role = "role" if "role" in df.columns else None
    if role is None:
        return pd.DataFrame()
    return df[[col, role]].rename(columns={col: "user", role: "role"}).drop_duplicates("user")


def main() -> None:
    for p in (CERT_LOGON, CERT_DEVICE, CERT_FILE, CERT_HTTP, CERT_EMAIL):
        require(p, "Expected the CERT r4.2 logs.")

    bad_days = load_labels()

    frames = [agg_logon(), agg_device(), agg_file(), agg_email(), agg_http()]
    df = frames[0]
    for f in frames[1:]:
        df = df.join(f, how="outer")

    df = df.fillna(0).reset_index()
    df["day"] = pd.to_datetime(df["day"])

    # Label the user-day.
    df["label"] = [int((u, d) in bad_days) for u, d in zip(df["user"], df["day"])]

    BASELINE_COLS = ("logon_after_hours", "usb_connects", "file_events",
                     "http_visits", "email_ext_recipients", "http_cloud_sites",
                     "logon_off_own_pc", "file_off_own_pc")

    # --- Behaviour relative to that user's own baseline ---------------------
    # A director downloading 200 files is normal; an analyst doing it is not.
    # These z-scores are what let one model serve everyone in the company.
    for col in BASELINE_COLS:
        g = df.groupby("user")[col]
        mean, std = g.transform("mean"), g.transform("std").replace(0, np.nan)
        df[f"z_{col}"] = ((df[col] - mean) / std).fillna(0)

    roles = load_roles()
    if not roles.empty:
        df = df.merge(roles, on="user", how="left")
        df["role"] = df["role"].fillna("unknown")

        # --- Behaviour relative to the user's PEER GROUP --------------------
        # The brief's example is "an HR employee accessing R&D files". That is
        # not a deviation from the person's own history - a determined insider
        # can be consistently sneaky, and their personal baseline quietly moves
        # with them until the behaviour looks normal *for them*. It is a
        # deviation from **what everyone else with the same job title does**.
        #
        # So each behaviour is z-scored a second time, against the same-role
        # population on the same day-of-week rhythm. A recruiter copying files
        # like a scientist stands out here even if it is routine for them.
        #
        # Two baselines answer two different questions, and an investigator
        # wants both: "unusual for them" and "unusual for their job".
        for col in BASELINE_COLS:
            g = df.groupby("role")[col]
            mean, std = g.transform("mean"), g.transform("std").replace(0, np.nan)
            df[f"zrole_{col}"] = ((df[col] - mean) / std).fillna(0)

        # How far this user's typical behaviour sits from their role's typical
        # behaviour - a per-user trait rather than a per-day one. A large value
        # means "this person has never worked like their colleagues".
        user_mean = df.groupby(["user"])[list(BASELINE_COLS)].transform("mean")
        role_mean = df.groupby(["role"])[list(BASELINE_COLS)].transform("mean")
        role_std = df.groupby(["role"])[list(BASELINE_COLS)].transform("std").replace(0, np.nan)
        drift = ((user_mean - role_mean) / role_std).fillna(0)
        df["role_drift"] = drift.abs().mean(axis=1)
        # The single worst behaviour, which an average would wash out.
        df["role_drift_max"] = drift.abs().max(axis=1)

    df = df.replace([np.inf, -np.inf], 0)

    out = FEATURES / "p4_user_days.parquet"
    df.to_parquet(out, index=False)

    n_bad = int(df["label"].sum())
    print(f"\nwrote {out}")
    print(f"  {len(df):,} user-days, {df['user'].nunique():,} users")
    print(f"  {n_bad:,} malicious user-days ({n_bad / len(df) * 100:.4f}%)")


if __name__ == "__main__":
    main()
