"""CSD6011 - ML in Cybersecurity: unified SOC dashboard.

Loads the four trained practicals and replays real samples from the real datasets
through them, so the demo shows live model decisions rather than a canned video.

    python dashboard/app.py      ->  http://127.0.0.1:5000

Every verdict on screen is a genuine model prediction on a genuine record from
CIC-IDS2017 / CIC-Bell-DNS-EXF-2021 / the Android corpus / CERT r4.2.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from flask import Flask, jsonify, render_template, request

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from common.paths import FEATURES, MODELS, REPORTS  # noqa: E402

app = Flask(__name__)

# --------------------------------------------------------------------------- #
# Practical registry - everything the UI needs to know about each detector.
# --------------------------------------------------------------------------- #
PRACTICALS = {
    "p1": {
        "title": "Intrusion Detection",
        "subtitle": "SSH brute-force in network flows",
        "owner": "Yash",
        "dataset": "CIC-IDS2017",
        "model": "p1_random_forest.joblib",
        "features": "p1_ssh_bruteforce.parquet",
        "label_col": "label",
        "classes": ["benign", "ssh-bruteforce"],
        "unit": "flow",
        "reports": ["p1_random_forest", "p1_lstm"],
    },
    "p2": {
        "title": "Anomaly Identification",
        "subtitle": "DNS tunnelling / data exfiltration",
        "owner": "Liza",
        "dataset": "CIC-Bell-DNS-EXF-2021",
        "model": "p2_windowed_isolation_forest.joblib",
        "features": "p2_dns_windowed.parquet",
        "label_col": "label",
        "classes": ["benign", "exfiltration"],
        "unit": "DNS window",
        "anomaly": True,
        "reports": ["p2_windowed_isolation_forest", "p2_windowed_one_class_svm"],
    },
    "p3": {
        "title": "Malware Classification",
        "subtitle": "Android APK static + behavioural fusion",
        "owner": "Shivom",
        "dataset": "Android Malware 2018-2022",
        "model": "p3_hybrid_random_forest.joblib",
        "features": None,  # built by joining the two APK views
        "label_col": "category",
        "unit": "APK",
        "multiclass": True,
        "reports": ["p3_hybrid_random_forest_grouped", "p3_static_random_forest_grouped",
                    "p3_dynamic_random_forest_grouped"],
    },
    "p4": {
        "title": "Insider Threat Detection",
        "subtitle": "Abnormal employee activity",
        "owner": "Anirud",
        "dataset": "CERT r4.2",
        "model": "p4_logistic_regression.joblib",
        "features": "p4_user_days.parquet",
        "label_col": "label",
        "classes": ["normal", "insider"],
        "unit": "user-day",
        "explain": True,
        "reports": ["p4_logistic_regression", "p4_random_forest"],
    },
}

_cache: dict = {}


def load_bundle(pid: str):
    """Lazily load a model + its replay pool, so startup stays fast."""
    if pid in _cache:
        return _cache[pid]

    cfg = PRACTICALS[pid]
    path = MODELS / cfg["model"]
    if not path.exists():
        return None
    bundle = joblib.load(path)

    if pid == "p3":
        static = pd.read_parquet(FEATURES / "p3_static.parquet").drop_duplicates("sha256")
        dyn = pd.read_parquet(FEATURES / "p3_dynamic.parquet").drop_duplicates("sha256")
        dyn = dyn.drop(columns=["family", "category"], errors="ignore")
        pool = static.merge(dyn, on="sha256", how="inner")
    else:
        pool = pd.read_parquet(FEATURES / cfg["features"])
        # These pools are large; a sample is plenty for a live replay.
        if len(pool) > 60_000:
            pool = pool.sample(60_000, random_state=7)

    _cache[pid] = (bundle, pool, cfg)
    return _cache[pid]


def score_rows(pid: str, rows: pd.DataFrame) -> list[dict]:
    """Run the practical's model over some rows and shape them for the UI."""
    bundle, _, cfg = _cache[pid]
    model = bundle["model"]
    feats = bundle["features"]

    X = rows.reindex(columns=feats, fill_value=0)
    X = X.apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], 0).fillna(0)

    out = []
    if cfg.get("anomaly"):
        scaler = bundle["scaler"]
        Xs = scaler.transform(X)
        score = -model.score_samples(Xs)
        thr = bundle["threshold"]
        pred = (score > thr).astype(int)
        # Map the raw anomaly score onto 0-1 around the calibrated threshold.
        conf = 1 / (1 + np.exp(-(score - thr) * 4))
    elif cfg.get("multiclass"):
        proba = model.predict_proba(X)
        pred = proba.argmax(1)
        conf = proba.max(1)
    else:
        # P4 saves the scaler beside the model rather than inside a Pipeline, so
        # the transform has to be applied here. P1's bundle has no scaler and
        # falls through unchanged.
        scaler = bundle.get("scaler")
        proba = model.predict_proba(scaler.transform(X) if scaler is not None else X)[:, 1]
        # Use the model's own calibrated threshold where it has one. For P4 the
        # 0.5 default would be badly wrong: the operating point is chosen to
        # meet an alert budget and sits far below it.
        thr = bundle.get("threshold", 0.5)
        pred = (proba >= thr).astype(int)
        conf = proba

    classes = bundle.get("classes") or cfg.get("classes", ["0", "1"])

    for i, (_, row) in enumerate(rows.iterrows()):
        truth_raw = row.get(cfg["label_col"])
        if cfg.get("multiclass"):
            predicted = classes[int(pred[i])]
            truth = str(truth_raw)
            malicious = True  # every APK in the corpus is malware
        else:
            predicted = classes[int(pred[i])]
            truth = classes[int(truth_raw)] if pd.notna(truth_raw) else "?"
            malicious = bool(pred[i])

        item = {
            "predicted": predicted,
            "truth": truth,
            "correct": bool(predicted == truth),
            "confidence": round(float(conf[i]), 4),
            "malicious": malicious,
            "detail": build_detail(pid, row),
        }
        if cfg.get("explain"):
            item["reasons"] = explain_linear(bundle, X.iloc[i], feats)
        out.append(item)
    return out


def build_detail(pid: str, row: pd.Series) -> dict:
    """The human-readable context shown on each alert card."""
    if pid == "p1":
        return {
            "Source IP": str(row.get("ctx_Source_IP", "-")),
            "Destination": f"{row.get('ctx_Destination_IP', '-')}:{int(row.get('ctx_Destination_Port', 0) or 0)}",
            "Duration": f"{int(row.get('Flow Duration', 0) or 0):,} us",
            "Fwd packets": int(row.get("Total Fwd Packets", 0) or 0),
            # The rate feature the brief asks for, shown as the analyst sees it.
            "SSH attempts/min": int(row.get("src_ssh_per_min", 0) or 0),
        }
    if pid == "p2":
        return {
            "Queries": int(row.get("n_queries", 0) or 0),
            "Mean subdomain len": round(float(row.get("subdomain_length_mean", 0) or 0), 2),
            "Mean entropy": round(float(row.get("entropy_mean", 0) or 0), 3),
            "Queries/sec": round(float(row.get("queries_per_second", 0) or 0), 2),
        }
    if pid == "p3":
        return {
            "Family": str(row.get("family", "-")),
            "Permissions": int(row.get("n_permissions", 0) or 0),
            "C2 hints": int(row.get("n_c2_hints", 0) or 0),
            "Autostarts": "yes" if row.get("autostarts_without_user") else "no",
        }
    if pid == "p4":
        day = row.get("day")
        return {
            "User": str(row.get("user", "-")),
            "Date": str(pd.to_datetime(day).date()) if pd.notna(day) else "-",
            "After-hours logons": int(row.get("logon_after_hours", 0) or 0),
            "USB connects": int(row.get("usb_connects", 0) or 0),
            "Files copied": int(row.get("file_events", 0) or 0),
        }
    return {}


def explain_linear(bundle, x: pd.Series, feats: list[str], top: int = 4) -> list[dict]:
    """Per-alert reasons: which behaviours pushed this user-day's score up.

    This is the whole reason Practical 4 uses logistic regression - an HR-facing
    alert has to name the behaviour, not just emit a number.
    """
    clf, scaler = bundle["model"], bundle.get("scaler")
    if scaler is None:                       # older Pipeline-shaped bundle
        scaler, clf = clf.named_steps["scale"], clf.named_steps["clf"]
    z = (x.to_numpy(dtype=float) - scaler.mean_) / np.sqrt(scaler.var_ + 1e-12)
    contrib = z * clf.coef_[0]
    order = np.argsort(contrib)[::-1][:top]
    return [
        {"feature": feats[i], "contribution": round(float(contrib[i]), 3),
         "value": round(float(x.iloc[i]), 2)}
        for i in order if contrib[i] > 0
    ]


# --------------------------------------------------------------------------- #
# Routes
# --------------------------------------------------------------------------- #
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/summary")
def api_summary():
    """Headline metrics for every practical, read from the saved reports."""
    out = {}
    for pid, cfg in PRACTICALS.items():
        entry = {k: cfg[k] for k in ("title", "subtitle", "owner", "dataset", "unit")}
        entry["available"] = (MODELS / cfg["model"]).exists()
        entry["models"] = []
        for name in cfg["reports"]:
            f = REPORTS / f"{name}.json"
            if not f.exists():
                continue
            m = json.loads(f.read_text())
            entry["models"].append({
                "name": name,
                "accuracy": m.get("accuracy"),
                "precision": m.get("precision"),
                "recall": m.get("recall"),
                "f1": m.get("f1"),
                "roc_auc": m.get("roc_auc"),
                "fpr": m.get("false_positive_rate"),
                "labels": m.get("labels"),
                "confusion_matrix": m.get("confusion_matrix"),
            })
        out[pid] = entry
    return jsonify(out)


@app.route("/api/replay/<pid>")
def api_replay(pid: str):
    """Return a batch of freshly scored real records - the live feed."""
    if pid not in PRACTICALS:
        return jsonify({"error": "unknown practical"}), 404

    loaded = load_bundle(pid)
    if loaded is None:
        return jsonify({"error": f"model not trained yet: {PRACTICALS[pid]['model']}"}), 503

    _, pool, cfg = loaded
    n = min(int(request.args.get("n", 6)), 40)

    # Bias the sample towards attacks so a short demo actually shows detections,
    # and say so in the payload rather than hiding it.
    attack_ratio = float(request.args.get("attack_ratio", 0.35))
    if not cfg.get("multiclass") and cfg["label_col"] in pool.columns:
        n_bad = int(round(n * attack_ratio))
        bad = pool[pool[cfg["label_col"]] == 1]
        good = pool[pool[cfg["label_col"]] == 0]
        parts = []
        if len(bad) and n_bad:
            parts.append(bad.sample(min(n_bad, len(bad))))
        if len(good):
            parts.append(good.sample(min(n - n_bad, len(good))))
        rows = pd.concat(parts).sample(frac=1)
    else:
        rows = pool.sample(min(n, len(pool)))

    return jsonify({"items": score_rows(pid, rows), "sampling_note":
                    f"~{int(attack_ratio * 100)}% malicious by design, for demo density"})


@app.route("/api/report/<name>")
def api_report(name: str):
    f = REPORTS / f"{name}.json"
    if not f.exists():
        return jsonify({"error": "not found"}), 404
    return jsonify(json.loads(f.read_text()))


if __name__ == "__main__":
    print("\n  CSD6011 SOC dashboard  ->  http://127.0.0.1:5000\n")
    missing = [c["model"] for c in PRACTICALS.values() if not (MODELS / c["model"]).exists()]
    if missing:
        print("  note: these models are not trained yet, their panels will show as pending:")
        for m in missing:
            print(f"    - {m}")
        print()
    app.run(debug=False, port=5000)
