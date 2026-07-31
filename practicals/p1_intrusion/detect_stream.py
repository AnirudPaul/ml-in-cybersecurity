"""Practical 1 - Intrusion Detection (owner: Yash)
Step 3/3: the deployment step - flag suspicious SSH connections **in real time**.

`train.py` proves the model works on a table that already exists. That is not the
same as the brief's third workflow step, which asks for the detector to run
against traffic as it arrives. This module does that.

The difference is not cosmetic, and it is the whole point of this file:

    prepare.py  computes each flow's per-minute features with `groupby.transform`,
                which sees the WHOLE minute - including flows that had not
                happened yet when this flow arrived.

    a live SOC  only ever knows the past.

So a model trained on batch features can quietly rely on information a deployed
detector will never have. Here every rate feature is recomputed from a **trailing
60-second window** - only flows already seen - and the same trained Random Forest
is scored against those. Comparing the two answers a real question: *does this
detector survive deployment, or only the lab?*

Run:  python -m practicals.p1_intrusion.detect_stream
      python -m practicals.p1_intrusion.detect_stream --limit 50000
"""
from __future__ import annotations

import argparse
import json
import time
from collections import defaultdict, deque

import joblib
import numpy as np
import pandas as pd

from common.evaluate import report
from common.paths import FEATURES, MODELS, REPORTS

DATA = FEATURES / "p1_ssh_bruteforce.parquet"
MODEL = MODELS / "p1_random_forest.joblib"

WINDOW_SECONDS = 60
SSH_PORT = 22
# Flows are scored in small batches. A per-row `predict()` call spends all its
# time in scikit-learn overhead; real pipelines micro-batch for the same reason.
BATCH = 512

# The columns prepare.py builds with full-minute knowledge. These are exactly the
# ones a live detector has to recompute from the past alone.
RATE_COLS = [
    "src_flows_per_min", "src_ssh_per_min", "src_ssh_share",
    "src_distinct_dst_per_min", "src_distinct_dport_per_min",
    "dst_flows_per_min", "dst_distinct_src_per_min",
    "src_target_concentration",
    "src_mean_duration_per_min", "src_std_duration_per_min", "src_duration_cv",
]


class TrailingWindow:
    """Everything seen in the last `WINDOW_SECONDS`, indexed by host.

    A real sensor keeps exactly this: a bounded buffer of recent activity. Old
    events fall out of the front as the clock advances, so memory is a function
    of traffic *rate*, not of how long the sensor has been running.
    """

    def __init__(self, seconds: int = WINDOW_SECONDS):
        self.seconds = seconds
        self.by_src: dict[str, deque] = defaultdict(deque)
        self.by_dst: dict[str, deque] = defaultdict(deque)

    def _evict(self, dq: deque, now: float) -> None:
        cutoff = now - self.seconds
        while dq and dq[0][0] < cutoff:
            dq.popleft()

    def add(self, ts: float, src: str, dst: str, dport, dur: float, is_ssh: bool) -> None:
        self.by_src[src].append((ts, dst, dport, dur, is_ssh))
        self.by_dst[dst].append((ts, src))

    def features(self, ts: float, src: str, dst: str) -> dict[str, float]:
        """The same 11 rate features, from the past only."""
        s = self.by_src[src]
        d = self.by_dst[dst]
        self._evict(s, ts)
        self._evict(d, ts)

        n = len(s)
        out: dict[str, float] = {}
        if n == 0:
            # This flow is the first thing we have seen from the host. Report a
            # single-flow window rather than zeros, which is what it actually is.
            out["src_flows_per_min"] = 1.0
            out["src_ssh_per_min"] = 0.0
            out["src_ssh_share"] = 0.0
            out["src_distinct_dst_per_min"] = 1.0
            out["src_distinct_dport_per_min"] = 1.0
            out["src_target_concentration"] = 1.0
            out["src_mean_duration_per_min"] = 0.0
            out["src_std_duration_per_min"] = 0.0
            out["src_duration_cv"] = 0.0
        else:
            ssh = sum(1 for e in s if e[4])
            dsts = {e[1] for e in s}
            dports = {e[2] for e in s}
            durs = np.fromiter((e[3] for e in s), dtype=np.float64, count=n)
            mean_dur = float(durs.mean())
            std_dur = float(durs.std(ddof=1)) if n > 1 else 0.0
            out["src_flows_per_min"] = float(n)
            out["src_ssh_per_min"] = float(ssh)
            out["src_ssh_share"] = ssh / n
            out["src_distinct_dst_per_min"] = float(len(dsts))
            out["src_distinct_dport_per_min"] = float(len(dports))
            out["src_target_concentration"] = 1.0 / max(len(dsts), 1)
            out["src_mean_duration_per_min"] = mean_dur
            out["src_std_duration_per_min"] = std_dur
            out["src_duration_cv"] = std_dur / mean_dur if mean_dur else 0.0

        out["dst_flows_per_min"] = float(len(d)) or 1.0
        out["dst_distinct_src_per_min"] = float(len({e[1] for e in d})) or 1.0
        return out


def load_stream(limit: int | None) -> tuple[pd.DataFrame, list[str], object]:
    """Replay source: the prepared flows, put back into arrival order."""
    df = pd.read_parquet(DATA)
    bundle = joblib.load(MODEL)
    feat_names = bundle["features"]

    df["_ts"] = pd.to_datetime(df["ctx_Timestamp"], errors="coerce", dayfirst=True)
    # Flows whose timestamp did not parse have no place in a time-ordered replay.
    df = df.dropna(subset=["_ts"]).sort_values("_ts").reset_index(drop=True)
    if limit:
        df = df.head(limit)
    return df, feat_names, bundle["model"]


def run(limit: int | None = None) -> dict:
    df, feat_names, model = load_stream(limit)
    print(f"replaying {len(df):,} flows in arrival order "
          f"({df['_ts'].min()} -> {df['_ts'].max()})")
    print(f"trailing window: {WINDOW_SECONDS}s, batch size: {BATCH}\n")

    win = TrailingWindow()

    ts_all = (df["_ts"].astype("int64") // 10**9).to_numpy()
    src_all = df["ctx_Source_IP"].astype(str).to_numpy()
    dst_all = df["ctx_Destination_IP"].astype(str).to_numpy()
    dport_all = pd.to_numeric(df["ctx_Destination_Port"], errors="coerce").fillna(-1).to_numpy()
    dur_all = pd.to_numeric(df.get("Flow Duration", pd.Series(0, index=df.index)),
                            errors="coerce").fillna(0).to_numpy()
    y_all = df["label"].to_numpy()

    # Static (per-flow) part of the feature matrix never changes; only the rate
    # columns get overwritten per flow, so build the block once.
    X = df.reindex(columns=feat_names).apply(pd.to_numeric, errors="coerce")
    X = X.replace([np.inf, -np.inf], 0).fillna(0).to_numpy(dtype=np.float32)
    rate_idx = [feat_names.index(c) for c in RATE_COLS if c in feat_names]
    rate_names = [c for c in RATE_COLS if c in feat_names]

    alerts: list[dict] = []
    preds = np.zeros(len(df), dtype=np.int8)
    scores = np.zeros(len(df), dtype=np.float32)
    buf_rows: list[int] = []
    t0 = time.perf_counter()

    def flush() -> None:
        if not buf_rows:
            return
        idx = np.array(buf_rows)
        proba = model.predict_proba(X[idx])[:, 1]
        p = (proba >= 0.5).astype(np.int8)
        preds[idx] = p
        scores[idx] = proba
        for row, pred in zip(buf_rows, p):
            if pred == 1 and dport_all[row] == SSH_PORT:
                alerts.append({
                    "time": str(df["_ts"].iloc[row]),
                    "source": src_all[row],
                    "target": dst_all[row],
                    "ssh_flows_last_60s": float(X[row, feat_names.index("src_ssh_per_min")]),
                })
        buf_rows.clear()

    for i in range(len(df)):
        ts, src, dst = float(ts_all[i]), src_all[i], dst_all[i]
        is_ssh = dport_all[i] == SSH_PORT

        # Score against what the sensor knows BEFORE this flow is absorbed.
        live = win.features(ts, src, dst)
        for j, name in zip(rate_idx, rate_names):
            X[i, j] = live[name]

        win.add(ts, src, dst, dport_all[i], float(dur_all[i]), is_ssh)

        buf_rows.append(i)
        if len(buf_rows) >= BATCH:
            flush()
    flush()

    elapsed = time.perf_counter() - t0

    # Same reporting path as every other model in the project, so the streaming
    # numbers sit in an identical schema and get their own confusion matrix and
    # ROC curve next to the batch ones.
    metrics = report(
        "p1_streaming_random_forest", y_all, preds, scores,
        labels=["benign", "ssh-bruteforce"],
        extra={
            "mode": f"streaming, trailing {WINDOW_SECONDS}s window, past-only features",
            "throughput_flows_per_sec": round(len(df) / elapsed, 1),
            "wall_time_seconds": round(elapsed, 1),
            "ssh_alerts": len(alerts),
        },
    )
    precision, recall, f1 = metrics["precision"], metrics["recall"], metrics["f1"]
    tp = int(((preds == 1) & (y_all == 1)).sum())
    fp = int(((preds == 1) & (y_all == 0)).sum())
    fn = int(((preds == 0) & (y_all == 1)).sum())

    print(f"\n{'=' * 62}\n  STREAMING DETECTION (trailing {WINDOW_SECONDS}s window)\n{'=' * 62}")
    print(f"  flows replayed        {len(df):,}")
    print(f"  wall time             {elapsed:.1f}s")
    print(f"  throughput            {len(df) / elapsed:,.0f} flows/sec")
    print(f"  SSH alerts raised     {len(alerts):,}")
    print(f"  accuracy              {metrics['accuracy']:.4f}")
    print(f"  false positives       {fp:,}")
    print(f"\n  confusion matrix (rows = actual, cols = predicted):")
    cm = metrics["confusion_matrix"]
    print(f"                    pred benign   pred attack")
    print(f"    actual benign  {cm[0][0]:>12,}  {cm[0][1]:>12,}")
    print(f"    actual attack  {cm[1][0]:>12,}  {cm[1][1]:>12,}")

    if alerts:
        first = alerts[0]
        print(f"\n  first alert: {first['source']} -> {first['target']} "
              f"at {first['time']} "
              f"({first['ssh_flows_last_60s']:.0f} SSH flows in the previous 60s)")
        attackers = pd.Series([a["source"] for a in alerts]).value_counts()
        print(f"  distinct alerting sources: {len(attackers)}")
        print(attackers.head(5).to_string())

    result = {
        "mode": "streaming (trailing window, past-only features)",
        "window_seconds": WINDOW_SECONDS,
        "flows": int(len(df)),
        "throughput_flows_per_sec": round(len(df) / elapsed, 1),
        "ssh_alerts": len(alerts),
        "accuracy": metrics["accuracy"],
        "precision": precision, "recall": recall, "f1": f1,
        "roc_auc": metrics.get("roc_auc"),
        "confusion_matrix": metrics["confusion_matrix"],
        "labels": metrics["labels"],
        "false_positives": fp, "true_positives": tp, "false_negatives": fn,
        "first_alerts": alerts[:10],
    }
    (REPORTS / "p1_streaming.json").write_text(json.dumps(result, indent=2))
    print(f"\nwrote {REPORTS / 'p1_streaming.json'}")
    return result


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--limit", type=int, default=None,
                    help="replay only the first N flows (quick demo)")
    args = ap.parse_args()
    run(args.limit)


if __name__ == "__main__":
    main()
