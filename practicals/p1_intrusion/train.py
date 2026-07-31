"""Practical 1 - Intrusion Detection (owner: Yash)
Step 2/2: train and compare two detectors for SSH brute-force traffic.

  * Random Forest - per-flow classifier, fast and directly interpretable.
  * LSTM          - reads a *sequence* of consecutive flows from the same source
                    host, which is how a brute force actually looks: one failed
                    login is noise, forty in ninety seconds is an attack.

Run:  python -m practicals.p1_intrusion.train
"""
from __future__ import annotations

import json

import joblib
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from common.evaluate import report, save_feature_importance
from common.paths import FEATURES, MODELS, REPORTS

DATA = FEATURES / "p1_ssh_bruteforce.parquet"
SEQ_LEN = 10          # flows per sequence window
SEED = 42


# --------------------------------------------------------------------------- #
# Random Forest
# --------------------------------------------------------------------------- #
def train_random_forest(X, y, feat_names, name: str = "p1_random_forest", save: bool = True):
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.3, stratify=y, random_state=SEED)

    clf = RandomForestClassifier(
        n_estimators=200,
        max_depth=None,
        min_samples_leaf=2,
        n_jobs=-1,
        random_state=SEED,
        # Brute-force flows are only 1.35% of traffic; without this the model can
        # score 98.6% by calling everything benign.
        class_weight="balanced_subsample",
    )
    clf.fit(Xtr, ytr)

    pred = clf.predict(Xte)
    proba = clf.predict_proba(Xte)[:, 1]
    m = report(name, yte, pred, proba, labels=["benign", "ssh-bruteforce"])
    save_feature_importance(name, feat_names, clf.feature_importances_)

    if save:
        joblib.dump({"model": clf, "features": feat_names}, MODELS / f"{name}.joblib")
    return m


# --------------------------------------------------------------------------- #
# LSTM over per-host flow sequences
# --------------------------------------------------------------------------- #
class FlowLSTM(nn.Module):
    def __init__(self, n_features: int, hidden: int = 64):
        super().__init__()
        self.lstm = nn.LSTM(n_features, hidden, num_layers=1, batch_first=True)
        self.head = nn.Sequential(nn.Dropout(0.2), nn.Linear(hidden, 1))

    def forward(self, x):
        out, _ = self.lstm(x)
        return self.head(out[:, -1, :]).squeeze(-1)  # classify on the final step


def build_sequences(df: pd.DataFrame, feat_names: list[str]):
    """Group flows by source host, order by time, slice into fixed windows.

    A window is labelled malicious if it contains any brute-force flow - the
    detector's job is to raise one alert per attacking session, not per packet.
    """
    df = df.copy()
    df["_ts"] = pd.to_datetime(df["ctx_Timestamp"], errors="coerce", dayfirst=True)
    df = df.sort_values(["ctx_Source_IP", "_ts"])

    seqs, labels = [], []
    for _, grp in df.groupby("ctx_Source_IP", sort=False):
        if len(grp) < SEQ_LEN:
            continue
        vals = grp[feat_names].to_numpy(dtype=np.float32)
        lab = grp["label"].to_numpy()
        # Non-overlapping windows keep train/test bleed low.
        for i in range(0, len(grp) - SEQ_LEN + 1, SEQ_LEN):
            seqs.append(vals[i:i + SEQ_LEN])
            labels.append(int(lab[i:i + SEQ_LEN].max()))

    return np.stack(seqs), np.array(labels)


def train_lstm(df: pd.DataFrame, feat_names: list[str]):
    X, y = build_sequences(df, feat_names)
    print(f"\nbuilt {len(X):,} sequences of length {SEQ_LEN} "
          f"({int(y.sum()):,} contain brute-force traffic)")

    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.3, stratify=y, random_state=SEED)

    # Scale on training data only, then apply - fitting on all of X would leak.
    scaler = StandardScaler().fit(Xtr.reshape(-1, Xtr.shape[-1]))
    def scale(a):
        return scaler.transform(a.reshape(-1, a.shape[-1])).reshape(a.shape).astype(np.float32)
    Xtr, Xte = scale(Xtr), scale(Xte)

    dev = "cuda" if torch.cuda.is_available() else "cpu"
    torch.manual_seed(SEED)
    model = FlowLSTM(Xtr.shape[-1]).to(dev)

    # Same imbalance problem as the RF, handled through the loss instead.
    pos_weight = torch.tensor([(y == 0).sum() / max((y == 1).sum(), 1)], dtype=torch.float32, device=dev)
    lossf = nn.BCEWithLogitsLoss(pos_weight=pos_weight)
    opt = torch.optim.Adam(model.parameters(), lr=1e-3)

    tr = torch.utils.data.TensorDataset(torch.from_numpy(Xtr), torch.from_numpy(ytr.astype(np.float32)))
    loader = torch.utils.data.DataLoader(tr, batch_size=128, shuffle=True)

    print(f"training LSTM on {dev} ...")
    for epoch in range(12):
        model.train()
        total = 0.0
        for xb, yb in loader:
            xb, yb = xb.to(dev), yb.to(dev)
            opt.zero_grad()
            loss = lossf(model(xb), yb)
            loss.backward()
            opt.step()
            total += loss.item() * len(xb)
        print(f"  epoch {epoch + 1:2d}/12  loss={total / len(tr):.4f}")

    model.eval()
    with torch.no_grad():
        logits = model(torch.from_numpy(Xte).to(dev)).cpu().numpy()
    proba = 1 / (1 + np.exp(-logits))
    pred = (proba >= 0.5).astype(int)

    m = report("p1_lstm", yte, pred, proba, labels=["benign", "ssh-bruteforce"],
               extra={"sequence_length": SEQ_LEN, "device": dev})

    torch.save({"state_dict": model.state_dict(), "n_features": Xtr.shape[-1]},
               MODELS / "p1_lstm.pt")
    joblib.dump(scaler, MODELS / "p1_lstm_scaler.joblib")
    return m


def main() -> None:
    df = pd.read_parquet(DATA)
    feat_names = [c for c in df.columns if c != "label" and not c.startswith("ctx_")]
    y = df["label"].to_numpy()

    # The per-minute rate features the brief asks for (attempts/minute, fan-out,
    # session-duration spread) all carry a src_/dst_ prefix. Training once with
    # and once without them measures what they are actually worth, instead of
    # asserting it - see docs/P1_INTRUSION_YASH.md section 4.
    flow_only = [c for c in feat_names if not c.startswith(("src_", "dst_"))]
    print(f"{len(feat_names)} features ({len(feat_names) - len(flow_only)} engineered rates)")

    print("\n--- ablation: raw flow columns only ---")
    rf_flow = train_random_forest(df[flow_only].to_numpy(dtype=np.float32), y, flow_only,
                                  name="p1_random_forest_flow_only", save=False)

    print("\n--- full model: flow columns + per-minute rates ---")
    rf = train_random_forest(df[feat_names].to_numpy(dtype=np.float32), y, feat_names)

    lstm = train_lstm(df, feat_names)

    (REPORTS / "p1_summary.json").write_text(json.dumps({
        "practical": "P1 - Intrusion Detection (SSH brute force)",
        "dataset": "CIC-IDS2017 Tuesday capture",
        "owner": "Yash",
        "models": {"random_forest": rf, "random_forest_flow_only": rf_flow, "lstm": lstm},
    }, indent=2))
    print("\nP1 complete.")


if __name__ == "__main__":
    main()
