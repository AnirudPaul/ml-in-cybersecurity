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

    E --> F["STATELESS view<br/>757,211 queries × 13<br/>lexical: length, entropy,<br/>numeric/upper/special counts"]
    E --> G["STATEFUL view<br/>262,105 records × 15<br/>TTL mean/variance, RR-type<br/>frequencies, parsed collections"]

    F --> H["WINDOWING<br/>sort by capture + time<br/>50 consecutive queries"]
    H --> I["mean / std / max per feature<br/>+ queries_per_second<br/>→ 15,140 windows × 43"]

    F --> J["Three views evaluated"]
    G --> J
    I --> J

    J --> K["Split: train = benign only<br/>calibrate = separate benign<br/>tune = small mixed<br/>test = benign + exfil"]
    K --> L["QuantileTransformer<br/>(normal output)"]
    L --> M["Isolation Forest<br/>300 trees, max_samples<br/>chosen on tune slice"]
    L --> N["One-Class SVM<br/>RBF, nu chosen<br/>on tune slice"]
    M --> O["Threshold @ 5% FPR<br/>on calibration slice"]
    N --> O
    O --> P["Evaluate + per-payload recall<br/>+ supervised ceiling"]

    style H fill:#14532d,color:#fff
    style K fill:#1e3a8a,color:#fff
```

**Run it:**
```bash
python -m practicals.p2_anomaly.prepare        # raw CSVs -> three feature views
python -m practicals.p2_anomaly.preprocess     # four-way split + alert budget
python -m practicals.p2_anomaly.train_iforest  # Isolation Forest
python -m practicals.p2_anomaly.train_ocsvm    # One-Class SVM
python -m practicals.p2_anomaly.evaluate       # rescore all six, budget sweep
python -m practicals.p2_anomaly.train          # or: all of the above in order
```

---

## 4. Results — and the experiment that matters

Six detectors: three feature views × two algorithms. Both algorithms have their
one significant hyperparameter selected on a small **labelled tuning slice**
(§5), so this compares algorithms rather than tuning effort.

| View | Unit | IF F1 | OCSVM F1 |
|---|---|---|---|
| stateless (per query) | one DNS query | 0.1158 | 0.1182 |
| stateful (per record) | one resolver record | 0.1169 | 0.1580 |
| **windowed (50 queries)** | **behavioural window** | 0.9834 | **0.9867** |

Note the per-query views sitting at ~0.51 accuracy on a balanced test set — that
is coin-flip, and it is the honest measure of how little a single DNS query says.

**Confusion matrices, windowed view** (8,124 test windows: 2,740 benign + 5,384 exfil):

| One-Class SVM (`nu=0.3`) | predicted benign | predicted exfil |
|---|---|---|
| **actual benign** | TN 2,613 | FP 127 |
| **actual exfil** | FN 18 | TP 5,366 |

| Isolation Forest (`max_samples=512`) | predicted benign | predicted exfil |
|---|---|---|
| **actual benign** | TN 2,620 | FP 120 |
| **actual exfil** | FN 60 | TP 5,324 |

**OCSVM:** accuracy 0.9822, precision 0.9769, recall 0.9967, ROC-AUC 0.9852, FPR 4.6%.
**IF:** accuracy 0.9778, precision 0.9780, recall 0.9889, ROC-AUC 0.9846, FPR 4.4%.

The two are within 0.003 F1 of each other. The SVM misses 18 windows to the
forest's 60; the forest is ~10× faster to fit and scales linearly. On this
evidence the honest statement is *the feature view decides the outcome, the
algorithm barely matters* — which is the opposite of where most effort usually
goes.

### Recall by payload type (windowed OCSVM)

| Payload | Heavy | Light |
|---|---|---|
| audio | 99.7% | 99.7% |
| compressed | 100.0% | 100.0% |
| exe | 99.8% | 99.2% |
| image | 99.7% | 100.0% |
| text | 99.3% | 100.0% |
| video | 99.7% | 100.0% |

### Why the per-query views fail — a real finding, not a bug

The first attempt scored F1 ≈ 0.11 and looked broken. The diagnostic is in
`evaluate.py --ceiling`: train a **supervised** Random Forest with full label
access on the same features and see how far anything could possibly get.

| View | Supervised ceiling (ROC-AUC) | Best one-class ROC-AUC |
|---|---|---|
| stateless (per query) | 0.8013 | 0.7754 |
| stateful (per record) | 0.8647 | 0.6192 |
| **windowed** | **0.9862** | **0.9852** |

That settles it: on the per-query views the ceiling is in the *data*, not the
model — **a single DNS query is genuinely weak evidence.** Plenty of legitimate
hostnames (CDNs, cloud storage, telemetry) are long, random-looking and
high-entropy.

On the windowed view the one-class detector reaches **0.9852 against a supervised
ceiling of 0.9862** — it gets within 0.001 of a model that was allowed to see
every answer, while never being shown a single attack. That is the strongest
result in this practical.

Exfiltration only becomes separable **in aggregate**: sustained runs of long,
numeric-heavy subdomains at an elevated query rate. Windowing took F1 from
0.12 → 0.9867. The failing views are kept in the report because that contrast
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

**Hyperparameter selection needs labels, and pretending otherwise is dishonest.**
The SVM's `nu` moves F1 on the windowed view from 0.75 to 0.99, and nothing in
benign-only data says which value is right. So the split has a fourth slice: a
small **mixed tuning set** (500 benign + 500 exfil), disjoint from the test set,
used only for choosing `nu` and the forest's `max_samples`. Training still never
sees an attack — the zero-day claim is intact — but model selection is no longer
pretending to be free.

| `nu` | tune F1 | test F1 |
|---|---|---|
| 0.01 | 0.8185 | 0.8386 |
| 0.05 *(the scikit-learn default)* | 0.7308 | 0.7481 |
| 0.10 | 0.8977 | 0.9145 |
| 0.20 | 0.9717 | 0.9845 |
| **0.30 ← selected** | **0.9727** | **0.9867** |
| 0.50 | 0.9458 | 0.9625 |

Selection reads the tune column only. Note that `max_samples=128` would have
given the forest a slightly better *test* F1 (0.9849) than the selected 512
(0.9834) — that gap is the honest price of not peeking, and it is small.

---

## 6. Dataset caveat worth raising

The brief lists "number of unique IP addresses and domains" as features. In the
stateful CSVs these arrive as **Python reprs of collections**, not numbers —
`distinct_ip` is the literal string `"set()"`, `unique_asn` is `"{'AS15169'}"`,
`unique_ttl` is `"[1, 1, 1, 1]"`. Running `pd.to_numeric` over them turns every
value into `NaN`, which then median-fills into a single constant, which is
exactly why they first looked "constant and useless". `prepare.py` parses them
with `ast.literal_eval` and counts them (`COLLECTION_COLS`). `distinct_ip` is
genuinely empty in this release; the rest carry real values.

`ttl_mean` and `ttl_variance` *do* vary and are among the strongest stateful
signals (benign TTL mean 92.8 vs exfil 11.5 — tunnelling tools set very low TTLs
to defeat caching).

**But measuring them shows they do not help this detector** — `train_iforest.py`
runs the ablation:

| View | Without the brief's features | With them |
|---|---|---|
| windowed | F1 0.9866 | F1 0.9808 |
| stateful | F1 0.1506 | F1 0.1069 |

The reason is specific to one-class learning: exfiltration sits **below** normal
on all of them — fewer distinct domains, lower TTL, no resolving ASN — and a
one-class detector scores *distance from the normal region*, so "lower than
typical but still inside the observed range" does not read as an outlier. They
are kept anyway: the brief names them, and the cost is under a point of F1.

---

## 7. Files

| Path | Purpose |
|---|---|
| `practicals/p2_anomaly/prepare.py` | Raw CSVs → the three feature views |
| `practicals/p2_anomaly/preprocess.py` | Four-way split, quantile scaling, alert-budget threshold |
| `practicals/p2_anomaly/train_iforest.py` | Isolation Forest + `max_samples` selection + brief-feature ablation |
| `practicals/p2_anomaly/train_ocsvm.py` | One-Class SVM + `nu` selection |
| `practicals/p2_anomaly/evaluate.py` | Rescores all six detectors, budget sweep, supervised ceiling |
| `practicals/p2_anomaly/train.py` | Orchestrator — runs the four above in order |
| `artifacts/features/p2_dns_windowed.parquet` | 15,140 × 51 (the good one) |
| `artifacts/models/p2_windowed_one_class_svm.joblib` | Best detector + scaler + threshold |

## 8. Limitations

1. Windows are **50 queries**, not a fixed time span — a slow tunnel spread over
   hours still forms one window. Time-based windows are the natural extension.
2. Only ~4.6% FPR at the chosen budget; on a real network with millions of daily
   queries that is still a large absolute alert count. The budget sweep in
   `evaluate.py` shows the trade: at a 1% budget recall collapses to 0.50.
3. Hyperparameter selection consumed 1,000 labelled rows. A true zero-day
   deployment would have no such labels and would have to ship a default —
   which, for the SVM, would have cost ~0.24 F1.
4. The One-Class SVM is quadratic to fit (0.04s at 5k rows, 3.4s at 40k) so it
   cannot scale to a real resolver log; the Isolation Forest is linear and would.
