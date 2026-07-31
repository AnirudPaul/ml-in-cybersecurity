---
layout: default
title: P2 — Anomaly Identification
---

# P2 — Anomaly Identification · **Liza**

> Detect deviations from normal behaviour (e.g. zero-day attacks) — unusual data
> exfiltration by a compromised server.
> **Dataset:** CIC-Bell-DNS-EXF-2021 · **Algorithms:** Isolation Forest, One-Class SVM

---

## 1. The problem

DNS exfiltration ("DNS tunnelling") hides stolen data inside subdomain labels. A
compromised server encodes a file into hostnames and "looks them up", so the data
leaves the network inside ordinary DNS queries that most firewalls allow.

The dataset provides benign traffic plus **light** and **heavy** exfiltration of
six payload types: audio, compressed, exe, image, text, video.

---

## 2. Why this is a *one-class* problem

This is the practical's core idea and the reason it is separate from P1.

```mermaid
flowchart LR
    A["Supervised (P1)"] --> A1["Learns benign AND attack"]
    A1 --> A2["Detects attacks<br/>it has seen before"]
    A2 --> A3["Blind to zero-days"]

    B["One-class (P2)"] --> B1["Learns ONLY benign"]
    B1 --> B2["Flags anything that<br/>deviates from normal"]
    B2 --> B3["Catches tools it has<br/>never seen"]

    style A3 fill:#7f1d1d,color:#fff
    style B3 fill:#14532d,color:#fff
```

Both detectors train on **benign traffic only** — they never see an attack label.
That is what makes this a zero-day method, and it also means **class imbalance
does not apply**: there is no minority class during training.

What replaces class weighting is **threshold calibration** (see §5).

---

## 3. Pipeline

```mermaid
flowchart TD
    A["Benign captures"] --> D["Read CSVs, tag label/scenario/type"]
    B["Attack_Light_Benign"] --> D
    C["Attack_heavy_Benign"] --> D

    D --> E["Clean: inf→NaN→median,<br/>clip ±1e12, drop constant cols"]

    E --> F["STATELESS view<br/>757,211 queries × 14<br/>lexical: length, entropy,<br/>numeric/upper/special counts"]
    E --> G["STATEFUL view<br/>262,105 records × 10<br/>TTL mean/variance,<br/>RR-type frequencies"]

    F --> H["WINDOWING<br/>sort by capture + time<br/>50 consecutive queries"]
    H --> I["mean / std / max per feature<br/>+ queries_per_second<br/>→ 15,140 windows × 44"]

    F --> J["Three views evaluated"]
    G --> J
    I --> J

    J --> K["Split: train = benign only<br/>calibrate = separate benign<br/>test = benign + exfil"]
    K --> L["QuantileTransformer<br/>(normal output)"]
    L --> M["Isolation Forest<br/>300 trees"]
    L --> N["One-Class SVM<br/>RBF, nu=0.05"]
    M --> O["Threshold @ 5% FPR<br/>on calibration slice"]
    N --> O
    O --> P["Evaluate + per-payload recall"]

    style H fill:#14532d,color:#fff
    style K fill:#1e3a8a,color:#fff
```

**Run it:**
```bash
python -m practicals.p2_anomaly.prepare
python -m practicals.p2_anomaly.train
```

---

## 4. Results — and the experiment that matters

| View | Unit | IF accuracy | IF F1 | OCSVM accuracy | OCSVM F1 |
|---|---|---|---|---|---|
| stateless (per query) | one DNS query | 0.5067 | 0.1137 | 0.5079 | 0.1155 |
| stateful (per record) | one resolver record | 0.5041 | 0.1059 | 0.5081 | 0.1083 |
| **windowed (50 queries)** | **behavioural window** | **0.9733** | **0.9794** | 0.7317 | 0.7466 |

Note the per-query views sitting at ~0.50 accuracy on a balanced test set — that
is coin-flip, and it is the honest measure of how little a single DNS query says.

**Confusion matrix, windowed Isolation Forest** (`p2_windowed_isolation_forest_confusion.png`):

|  | predicted benign | predicted exfil |
|---|---|---|
| **actual benign** | 3,082 | 158 |
| **actual exfil** | 86 | 5,798 |

158 false alarms out of 3,240 benign windows is the 4.9% FPR the threshold was
calibrated for; 86 missed windows out of 5,884 is 1.5%.

**Windowed Isolation Forest:** precision 0.9735, recall 0.9854, ROC-AUC 0.9861,
FPR 4.9%.

### Recall by payload type (windowed IF)

| Payload | Heavy | Light |
|---|---|---|
| audio | 98.6% | 100.0% |
| compressed | 98.3% | 98.5% |
| exe | 99.1% | 99.2% |
| image | 97.9% | 100.0% |
| text | 98.0% | 100.0% |
| video | 98.6% | 100.0% |

### Why the per-query views fail — a real finding, not a bug

The first attempt scored F1 ≈ 0.11 and looked broken. A **supervised** Random
Forest with full label access was run as a diagnostic and reached only
**AUC 0.80** on the same per-query features.

That proves the ceiling is in the *data*, not the model: **a single DNS query is
genuinely weak evidence.** Plenty of legitimate hostnames — CDNs, cloud storage,
telemetry — are long, random-looking and high-entropy.

Exfiltration only becomes separable **in aggregate**: sustained runs of long,
numeric-heavy subdomains at an elevated query rate. Windowing took F1 from
0.11 → 0.9794. The failing views are kept in the report because that contrast
*is* the experimental result.

---

## 5. Three preprocessing decisions that did all the work

1. **Windowing** — 50 consecutive queries per capture, aggregated to
   mean/std/max plus `queries_per_second`. This also produces exactly the
   "average and variance" features the brief asks for.

2. **QuantileTransformer, not StandardScaler.** These are heavy-tailed counts.
   Mean/std scaling leaves outliers that dominate the RBF kernel and tree splits;
   rank-mapping to a normal distribution makes the benign region compact — which
   is precisely what one-class methods need.

3. **`sld` excluded.** It is a numeric *encoding* of the second-level domain
   (mean ≈ 36,000 with a huge tail), not a measurement. It swamped every distance
   calculation, and both detectors were effectively splitting on an identifier.

**Threshold calibration:** the alert threshold is the 95th percentile of anomaly
scores on a **held-out benign slice** — a 5% alert budget. It is never chosen on
the test set, which would be scoring on the answers.

---

## 6. Dataset caveat worth raising

The brief lists "number of unique IP addresses and domains" as features. In this
release of the stateful view, **`distinct_ip`, `distinct_domains`, `unique_ttl`,
`unique_asn`, `reverse_dns`, `a_records` and `unique_country` are constant across
every single row** and are automatically dropped as zero-variance.

`ttl_mean` and `ttl_variance` *do* vary and are among the strongest stateful
signals (benign TTL mean 92.8 vs exfil 11.5 — tunnelling tools set very low TTLs
to defeat caching).

---

## 7. Files

| Path | Purpose |
|---|---|
| `practicals/p2_anomaly/prepare.py` | Builds all three feature views |
| `practicals/p2_anomaly/train.py` | IF + OCSVM, calibration, per-payload breakdown |
| `artifacts/features/p2_dns_windowed.parquet` | 15,140 × 44 (the good one) |
| `artifacts/models/p2_windowed_isolation_forest.joblib` | Deployed model + scaler + threshold |

## 8. Limitations

1. Windows are **50 queries**, not a fixed time span — a slow tunnel spread over
   hours still forms one window. Time-based windows are the natural extension.
2. Only ~4.6% FPR at the chosen budget; on a real network with millions of daily
   queries that is still a large absolute alert count.
3. One-Class SVM underperforms Isolation Forest here (0.74 vs 0.99) and is
   ~100× slower to fit — it is kept for the algorithm comparison the brief asks for.
