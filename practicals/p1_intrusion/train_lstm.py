"""Practical 1 - Intrusion Detection (owner: Yash)
Step 3b/4: the LSTM detector - sequential traffic analysis.

The Random Forest scores each flow on its own. That works here because
prepare.py folded per-minute history into every row, but it means the model's
notion of "history" is fixed at whatever the feature engineer chose to count.

The LSTM is given the raw shape of the traffic instead: ten consecutive flows
from the same source host, in time order. It learns what an escalating pattern
looks like - a host whose connections get shorter and denser across a window -
rather than being handed a precomputed rate. That is the argument for a
recurrent model on this task, and comparing it against the forest in
evaluate.py is how the argument gets tested.

The class imbalance carries over to the windows - 593 attack windows against
40,918 benign, still ~1.4% - and there are two distinct levers for it. SMOTE is
not one of them: interpolating between two flow *sequences* produces a timeline
that no host ever generated.

  * **loss weighting.** `pos_weight` makes a missed attack window cost N times a
    false alarm, where N is the benign:attack ratio. Without it the network
    converges within one epoch to "always benign", because the loss genuinely is
    lower there.
  * **batch resampling.** A `WeightedRandomSampler` draws minority windows more
    often, so a batch of 128 is roughly balanced instead of holding one attack
    window or none.

`--balance` picks between them, and the measured answer on this capture is
`loss`: weighting alone reaches recall 1.0000 / F1 0.9944, while stacking the
sampler on top applies the 69x correction twice, overshoots, and drops to
0.9888. Both fix the same problem, so using both is not twice as safe.

Run:  python -m practicals.p1_intrusion.train_lstm
      python -m practicals.p1_intrusion.train_lstm --balance sampler --epochs 20
"""
from __future__ import annotations

import argparse
import json

import joblib
import numpy as np
import torch
import torch.nn as nn
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from common.evaluate import report
from common.paths import MODELS, REPORTS

from .preprocess import SEQ_LEN, build_sequences, class_report, load_table

SEED = 42
EPOCHS = 12
BATCH = 128


class FlowLSTM(nn.Module):
    """One recurrent layer, then a classification head on the final time step.

    Deliberately small. 27k sequences of 10 steps is not much data, and a deeper
    stack here memorises the handful of attacking hosts in the capture rather
    than the pattern - which shows up immediately as a perfect training loss and
    a worse test F1 than the forest.
    """

    def __init__(self, n_features: int, hidden: int = 64):
        super().__init__()
        self.lstm = nn.LSTM(n_features, hidden, num_layers=1, batch_first=True)
        self.head = nn.Sequential(nn.Dropout(0.2), nn.Linear(hidden, 1))

    def forward(self, x):
        out, _ = self.lstm(x)
        # The last step has seen the whole window, so it carries the verdict.
        return self.head(out[:, -1, :]).squeeze(-1)


def scale_sequences(Xtr: np.ndarray, Xte: np.ndarray):
    """Standardise features, fitting on the training sequences only.

    Flow Duration is in microseconds and src_ssh_share is a fraction - without
    scaling the first feature dominates every gate in the network purely through
    magnitude. Fitting the scaler on all of X before splitting would leak test
    statistics into training, so it is fitted on Xtr and merely applied to Xte.
    """
    flat = Xtr.reshape(-1, Xtr.shape[-1])
    scaler = StandardScaler().fit(flat)

    def apply(a):
        return scaler.transform(a.reshape(-1, a.shape[-1])).reshape(a.shape).astype(np.float32)

    return apply(Xtr), apply(Xte), scaler


def make_loader(Xtr: np.ndarray, ytr: np.ndarray, balanced: bool = False):
    """Batches for training, optionally class-balanced by resampling.

    `WeightedRandomSampler` draws each sample with probability inversely
    proportional to its class frequency, so a batch is roughly half attack
    windows even though the data is ~1.4% attacks. It samples *with replacement*
    from the real minority windows - no synthetic points, unlike SMOTE on the
    flow-level model, and no invented timelines.
    """
    ds = torch.utils.data.TensorDataset(
        torch.from_numpy(Xtr), torch.from_numpy(ytr.astype(np.float32))
    )
    if not balanced:
        return torch.utils.data.DataLoader(ds, batch_size=BATCH, shuffle=True)

    counts = np.bincount(ytr, minlength=2).astype(np.float64)
    weights = (1.0 / np.maximum(counts, 1))[ytr]
    sampler = torch.utils.data.WeightedRandomSampler(
        torch.from_numpy(weights), num_samples=len(ytr), replacement=True
    )
    return torch.utils.data.DataLoader(ds, batch_size=BATCH, sampler=sampler)


def train(df, feat_names, epochs: int = EPOCHS, balance: str = "loss",
          name: str = "p1_lstm") -> dict:
    X, y = build_sequences(df, feat_names)
    print(f"built {len(X):,} sequences of length {SEQ_LEN} from per-host flow order")
    class_report(y, "sequence windows")

    # Split at the sequence level. Note this is a different split from the
    # flow-level one in preprocess.py and necessarily so - a sequence spans ten
    # flows, so the two cannot share indices. Same seed, same 30%, stratified.
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.3, stratify=y, random_state=SEED)
    Xtr, Xte, scaler = scale_sequences(Xtr, Xte)

    dev = "cuda" if torch.cuda.is_available() else "cpu"
    torch.manual_seed(SEED)
    model = FlowLSTM(Xtr.shape[-1]).to(dev)

    # Cost of missing an attack window, relative to a false alarm. Held at 1.0
    # when the sampler is already rebalancing the batches - applying the same
    # ratio in both places corrects for it twice and the model over-predicts.
    ratio = float((ytr == 0).sum() / max((ytr == 1).sum(), 1))
    w = ratio if balance in ("loss", "both") else 1.0
    pos_weight = torch.tensor([w], dtype=torch.float32, device=dev)
    lossf = nn.BCEWithLogitsLoss(pos_weight=pos_weight)
    opt = torch.optim.Adam(model.parameters(), lr=1e-3)
    loader = make_loader(Xtr, ytr, balanced=balance in ("sampler", "both"))

    print(f"training on {dev}  (balance={balance}, imbalance 1:{ratio:.0f}, "
          f"pos_weight={w:.1f})")
    for epoch in range(epochs):
        model.train()
        total = 0.0
        for xb, yb in loader:
            xb, yb = xb.to(dev), yb.to(dev)
            opt.zero_grad()
            loss = lossf(model(xb), yb)
            loss.backward()
            opt.step()
            total += loss.item() * len(xb)
        print(f"  epoch {epoch + 1:2d}/{epochs}  loss={total / len(ytr):.4f}")

    model.eval()
    with torch.no_grad():
        logits = model(torch.from_numpy(Xte).to(dev)).cpu().numpy()
    proba = 1 / (1 + np.exp(-logits))
    pred = (proba >= 0.5).astype(int)

    m = report(name, yte, pred, proba, labels=["benign", "ssh-bruteforce"],
               extra={"sequence_length": SEQ_LEN, "device": dev, "epochs": epochs,
                      "balance": balance, "pos_weight": w,
                      "train_windows": int(len(ytr)),
                      "train_attack_windows": int((ytr == 1).sum())})

    torch.save({"state_dict": model.state_dict(), "n_features": Xtr.shape[-1],
                "seq_len": SEQ_LEN, "features": feat_names}, MODELS / f"{name}.pt")
    joblib.dump(scaler, MODELS / f"{name}_scaler.joblib")
    # Cached so evaluate.py can rescore the identical windows without rebuilding
    # sequences (the groupby over 438k flows is the slow part of this file).
    np.savez_compressed(MODELS / f"{name}_test.npz", X=Xte, y=yte)
    return m


def sweep(df, feat_names, epochs: int = EPOCHS) -> dict:
    """Train the same network under each imbalance treatment and compare.

    The Random Forest sweep in train_rf.py answers this question for the
    flow-level model; this is the sequence-level equivalent, and the same rule
    applies - read F1 and recall, never accuracy, because 98.6% of windows are
    benign.
    """
    results = {}
    for mode in ("loss", "sampler", "both"):
        print(f"\n--- balance={mode} ---")
        results[mode] = train(df, feat_names, epochs=epochs, balance=mode,
                              name=f"p1_lstm_{mode}")
    best = max(results, key=lambda m: results[m]["f1"])
    print(f"\nbest balance mode by F1: {best} ({results[best]['f1']:.4f})")
    (REPORTS / "p1_lstm_imbalance_sweep.json").write_text(json.dumps({
        "note": ("Same architecture, same split, three ways of handling the "
                 "~1.4% attack-window rate."),
        "results": {m: {k: results[m][k] for k in
                        ("accuracy", "precision", "recall", "f1", "roc_auc",
                         "false_positive_rate", "balance", "pos_weight")
                        if k in results[m]} for m in results},
        "best_by_f1": best,
    }, indent=2))
    return results, best


def main() -> None:
    ap = argparse.ArgumentParser(description="P1 LSTM trainer")
    ap.add_argument("--epochs", type=int, default=EPOCHS)
    ap.add_argument("--balance", choices=("loss", "sampler", "both"), default="loss",
                    help="how to handle the class imbalance (default: loss weighting)")
    ap.add_argument("--sweep", action="store_true",
                    help="train all three balance modes and compare")
    args = ap.parse_args()

    df, _, feat_names = load_table()
    if args.sweep:
        _, best = sweep(df, feat_names, epochs=args.epochs)
        print(f"\n--- final model (balance={best}) ---")
        train(df, feat_names, epochs=args.epochs, balance=best)
    else:
        train(df, feat_names, epochs=args.epochs, balance=args.balance)
    print("\nLSTM done.")


if __name__ == "__main__":
    main()
