---
layout: default
title: Documentation Index
---

# Documentation — CSD6011 ML in Cybersecurity

| Document | Contents |
|---|---|
| **[PREPROCESSING.md](PREPROCESSING.md)** | All four datasets: cleaning, feature engineering, **class-imbalance strategy**, leakage control. Flowchart per dataset. |
| **[P1_INTRUSION_YASH.md](P1_INTRUSION_YASH.md)** | SSH brute force · CIC-IDS2017 · Random Forest + LSTM |
| **[P2_ANOMALY_LIZA.md](P2_ANOMALY_LIZA.md)** | DNS exfiltration · CIC-Bell-DNS-EXF-2021 · Isolation Forest + One-Class SVM |
| **[P3_MALWARE_SHIVOM.md](P3_MALWARE_SHIVOM.md)** | Android malware + **hybrid fusion** · RF + XGBoost |
| **[P4_INSIDER_ANIRUD.md](P4_INSIDER_ANIRUD.md)** | Insider threat · CERT r4.2 · Logistic Regression |
| **[VIVA_P4_ANIRUD.md](VIVA_P4_ANIRUD.md)** | **P4 viva script** · the twelve questions + Kali command sheet |
| **[P3_LIVE_DEMO.md](P3_LIVE_DEMO.md)** | **Runbook for demoing P3a + P3b live** · sandbox, Frida, Wireshark, JADX · every command in order |
| **[P3_VIVA_RUNBOOK.md](P3_VIVA_RUNBOOK.md)** | **One-sample follow-along flow chart** · the full P3a/P3b demo on a single APK in ~6 min |
| **[P3_APK_CATALOGUE.md](P3_APK_CATALOGUE.md)** | **All 606 APKs, numbered APK 1–606** · family, type, and measured capabilities per sample |
| **[P3_SAMPLE_CERBERUS.md](P3_SAMPLE_CERBERUS.md)** | Deep dive on the detonated sample · manifest, C2, full 60-second event timeline |
| **[SANDBOX_METHODOLOGY.md](SANDBOX_METHODOLOGY.md)** | Dynamic analysis: what is observed vs statically recovered, and why |
| **[MEMORY_AND_RUNNING.md](MEMORY_AND_RUNNING.md)** | How to run everything on 15 GB of RAM without the machine dying — and why it used to |
| **[WHY_THESE_SCORES.md](WHY_THESE_SCORES.md)** | **Why P1 scores 100%, P3 scores 59%, and P4's 99.7% accuracy is worth nothing.** Read before defending any number |

Each practical doc follows the same structure: **problem → pipeline flowchart →
results → key decisions → imbalance handling → files → limitations.**

---

## Ownership

```mermaid
flowchart TD
    R["CSD6011 — ML in Cybersecurity<br/>Dr. Hemraj"]

    R --> P1["P1 · Intrusion Detection<br/><b>Yash</b><br/>CIC-IDS2017"]
    R --> P2["P2 · Anomaly Identification<br/><b>Liza</b><br/>CIC-Bell-DNS-EXF-2021"]
    R --> P3["P3 · Malware Classification<br/>+ Hybrid Approach<br/><b>Shivom</b><br/>Android 2018–2022"]
    R --> P4["P4 · Insider Threat<br/><b>Anirud</b><br/>CERT r4.2"]

    P1 --> M1["RF F1 1.0000<br/>LSTM F1 0.9944"]
    P2 --> M2["OCSVM F1 0.9867<br/>IF F1 0.9834"]
    P3 --> M3["Hybrid F1 0.7338 random<br/>0.4573 grouped"]
    P4 --> M4["92% of insiders caught<br/>AUC 0.980"]

    M1 --> D["Flask SOC Dashboard<br/>live replay of all four"]
    M2 --> D
    M3 --> D
    M4 --> D
```

> Anirud implemented all four practicals end to end; the owner column is the
> presentation split within the group.

---

## Common pipeline shape

Every practical follows the same two-stage contract, which is why one dashboard
can serve all four:

```mermaid
flowchart LR
    A["Raw Datasets/<br/>(read-only)"] --> B["prepare.py<br/>or extract_*.py"]
    B --> C["artifacts/features/<br/>*.parquet"]
    C --> D["train.py"]
    D --> E["artifacts/models/<br/>*.joblib"]
    D --> F["artifacts/reports/<br/>*.json + *.png"]
    E --> G["dashboard/app.py"]
    F --> G
    G --> H["http://127.0.0.1:5000"]
```

`common/evaluate.py` generates identical metrics, confusion matrices and ROC
curves for all four, so the numbers are directly comparable.

### Beyond train/test — the brief's remaining workflow steps

| Module | Answers |
|---|---|
| `p1_intrusion/detect_stream.py` | "deploy to flag SSH connections **in real time**" — trailing-window replay, past-only features |
| `p3_malware/online.py` | the **zero-day** challenge — continual retraining vs a frozen model |
| `p3_malware/adversarial.py` | the **evasion** challenge — add-only mimicry attack + adversarial training |


---

## Accuracy and confusion matrices

Every model funnels through `common/evaluate.py`, so all of them write the same
block — accuracy, precision, recall, F1, ROC-AUC, FPR/FNR, a per-class
`classification_report`, and a **confusion matrix as both JSON and PNG**. That is
**65 model reports and 49 confusion matrices** in `artifacts/reports/`.

Accuracy is reported everywhere but is deliberately never the headline: at P4's
0.30% base rate, predicting "nobody is an insider" scores **99.70%**.

> **Every one of these numbers is explained in
> [WHY_THESE_SCORES.md](WHY_THESE_SCORES.md)** — including the four tests that
> prove P1's 100% is not leakage, and why P4's accuracy is *identical* to the
> do-nothing baseline.

| Model | Accuracy | F1 | Confusion matrix (rows = actual) |
|---|---|---|---|
| P1 Random Forest | **1.0000** | 1.0000 | `[[129623, 0], [0, 1769]]` — perfect |
| P1 LSTM | 0.9998 | 0.9944 | `[[12274, 2], [0, 178]]` |
| P1 streaming (deployed) | 1.0000 | 0.9986 | `[[432073, 1], [15, 5882]]` |
| P2 windowed One-Class SVM | 0.9822 | 0.9867 | `[[2613, 127], [18, 5366]]` |
| P2 windowed Isolation Forest | 0.9778 | 0.9834 | `[[2620, 120], [60, 5324]]` |
| P2 stateless IF (fails) | 0.5075 | 0.1158 | `[[38025, 1975], [37421, 2579]]` |
| P3 hybrid RF (grouped CV) | 0.5897 | 0.4573 | 7×7 — see `p3_hybrid_random_forest_grouped_confusion.png` |
| P4 Logistic Regression | 0.9970 | 0.6322 | `[[98173, 260], [39, 257]]` |
| P4 Random Forest | 0.9981 | 0.7575 | `[[98255, 178], [7, 289]]` |

**How to read the P4 one.** Its 0.9970 accuracy is *identical* to the accuracy of
predicting that nobody is ever an insider — which catches zero people, while this
model catches **23 of 25**. That is why `evaluate.py` scores the do-nothing
baseline as a third competitor and why P4 is judged on per-user recall and the
alert-budget curve in [P4_INSIDER_ANIRUD.md](P4_INSIDER_ANIRUD.md), never on
accuracy. The 260 false alarms are ~3 alerts a day across five months.

The multi-class P3 matrices are the interesting ones to show — they reveal
`spyware` and `banker` absorbing the small classes, which is what a 190-vs-8
class balance does.

---

## Results at a glance

| Practical | Best model | Key metric | Honest caveat |
|---|---|---|---|
| P1 | Random Forest | F1 **1.0000**, 0 false positives | Attacks come from one source IP; identifier columns had to be dropped |
| P2 | One-Class SVM (windowed) | F1 **0.9867**, 99%+ recall/payload | Per-query views genuinely fail (F1 ≈ 0.12) — reported, not hidden |
| P3 | RF hybrid | F1 0.7338 random / **0.4573 grouped** | Quote the grouped number; the 606-sample table is static recovery, validated by live detonation one sample at a time |
| P4 | Logistic Regression | **23/25 insiders (92%)** at 3.2 alerts/day, AUC 0.980 | Accuracy 0.9970 is identical to the do-nothing baseline — judge it on the alert-budget curve |
