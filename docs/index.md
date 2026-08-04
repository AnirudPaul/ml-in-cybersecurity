---
layout: default
title: ML in Cybersecurity — CSD6011
---

# Machine Learning in Cybersecurity

Four practicals, each trained on a **real published security dataset**, plus a
Flask SOC dashboard that replays real records through the trained models.

> **No malware samples, datasets or trained models are distributed here.** The
> source data is obtained from its original publishers; this repository contains
> code, documentation and results only.

| # | Practical | Dataset | Models | Headline result |
|---|---|---|---|---|
| P1 | Intrusion detection (SSH brute force) | CIC-IDS2017 | Random Forest, LSTM | F1 **1.0000** (and 0.9986 deployed live) |
| P2 | Anomaly identification (DNS exfiltration) | CIC-Bell-DNS-EXF-2021 | Isolation Forest, One-Class SVM | F1 **0.9867** windowed |
| P3 | Malware classification + hybrid fusion | Android Malware 2018–2022 | RF, XGBoost, CNN, LSTM, SVM | F1 0.734 random / **0.457** grouped |
| P4 | Insider threat detection | CERT r4.2 | Logistic Regression | **92%** of insiders caught at 3.2 alerts/day, AUC 0.980 |

---

## Start here

**[Why the scores are what they are](WHY_THESE_SCORES.md)** — read this before
quoting any number. P1 scores 100%, P3 scores 59%, and P4's 99.70% accuracy is
*identical to predicting "nobody is an insider"* — which catches nobody. Each is
explained, with the tests that back it.

---

## The practicals

| Document | Contents |
|---|---|
| **[P1 — Intrusion Detection](P1_INTRUSION_YASH.md)** | SSH brute force · CIC-IDS2017 · Random Forest + LSTM · real-time streaming deployment |
| ↳ **[P1 Viva prep (Yash)](VIVA_P1_YASH.md)** | The twelve viva questions answered, with the Kali demo command sheet |
| **[P2 — Anomaly Identification](P2_ANOMALY_LIZA.md)** | DNS exfiltration · one-class learning · why per-query fails and windowing works |
| ↳ **[P2 Viva prep (Liza)](VIVA_P2_LIZA.md)** | The twelve viva questions answered, with the Kali demo command sheet |
| **[P3 — Malware Classification](P3_MALWARE_SHIVOM.md)** | Static + dynamic + deep bytecode views · feature fusion · zero-day and evasion experiments |
| ↳ **[P3 Start here](P3_START_HERE_SOUMYA.md)** | **New to P3?** Read first — safety rules, what exists already, and the batch runner for several APKs |
| ↳ **[P3 Live demo runbook](P3_LIVE_DEMO.md)** | Every command for the P3a/P3b demo: contained Android sandbox, Frida hooks, Wireshark, JADX |
| ↳ **[P3 One-sample viva runbook](P3_VIVA_RUNBOOK.md)** | **Follow-along flow chart** — the whole P3a/P3b demo on a single APK, ~6 minutes |
| ↳ **[P3 APK catalogue](P3_APK_CATALOGUE.md)** | **All 606 APKs numbered** — what each one is and what it does |
| ↳ **[P3 Sample deep dive: Cerberus](P3_SAMPLE_CERBERUS.md)** | What the detonated sample is, and every event it produced in 60 seconds |
| **[P4 — Insider Threat](P4_INSIDER_ANIRUD.md)** | CERT r4.2 · 16 GB of logs → user-days · peer-group baselines · interpretable alerts |
| ↳ **[P4 Viva prep (Anirud)](VIVA_P4_ANIRUD.md)** | The twelve viva questions answered, with the Kali demo command sheet |

## Method and engineering

| Document | Contents |
|---|---|
| **[Preprocessing & class imbalance](PREPROCESSING.md)** | All four datasets: cleaning, feature engineering, imbalance strategy, leakage control |
| **[Sandbox methodology](SANDBOX_METHODOLOGY.md)** | What dynamic analysis was and was not done, and how to do it properly |
| **[Codebase structure](CODEBASE_STRUCTURE.md)** | **New here?** The whole repository mapped — every directory, the pattern all four practicals share, and where to change things |
| **[Memory & running](MEMORY_AND_RUNNING.md)** | Processing ~20 GB of data on a 15 GB machine without the OOM killer |
| **[Why these scores](WHY_THESE_SCORES.md)** | The honest reading of every headline number |

---

## How the four fit together

```mermaid
flowchart LR
    A["Raw Datasets/<br/>(read-only, not redistributed)"] --> B["prepare.py<br/>/ extract_*.py"]
    B --> C["artifacts/features/<br/>*.parquet"]
    C --> D["train.py"]
    D --> E["artifacts/models/"]
    D --> F["artifacts/reports/<br/>metrics · confusion matrices · ROC"]
    E --> G["dashboard/app.py"]
    F --> G
    G --> H["SOC console<br/>127.0.0.1:5000"]
```

Every practical follows the same two-stage contract — **prepare** turns raw logs
into a feature table, **train** fits models and writes a metrics report — which
is why one dashboard can serve all four. `common/evaluate.py` emits an identical
metric block for every model: accuracy, precision, recall, F1, ROC-AUC, FPR/FNR
and a confusion matrix, as JSON and PNG.

## Running it

```bash
pip install -r requirements.txt

python run_all.py                  # everything (~1 h, streams 16 GB of logs)
python run_all.py --skip-prepare   # retrain from cached features (~7 min)
python dashboard/app.py            # http://127.0.0.1:5000
```

The datasets are not included. Obtain them from their publishers
([CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html),
[CIC-Bell-DNS-EXF-2021](https://www.unb.ca/cic/datasets/dns-exf-2021.html),
[CERT Insider Threat](https://kilthub.cmu.edu/articles/dataset/Insider_Threat_Test_Dataset/12841247))
and place them under `Raw Datasets/` as described in the repository README.
