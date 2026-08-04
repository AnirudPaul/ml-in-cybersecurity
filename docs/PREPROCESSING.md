---
layout: default
title: Preprocessing & Class Imbalance
---

# Preprocessing & Class Imbalance — all four datasets

This document answers one question for every practical: **what was done to the raw
data before a model ever saw it, and how was class imbalance handled?**

---

## 1. The imbalance numbers we are dealing with

| Practical | Dataset | Minority class | Share | Imbalance ratio |
|---|---|---|---|---|
| P1 | CIC-IDS2017 (Tuesday) | SSH-Patator | 5,897 / 437,971 | **1.35%** (1:73) |
| P2 | CIC-Bell-DNS-EXF-2021 | exfiltration | 294,353 / 757,211 | 38.9% (1:1.6) |
| P3 | Android corpus | `miner` | 8 / 602 | **1.33%** (1:75) |
| P4 | CERT r4.2 | insider user-day | 986 / 330,285 | **0.30%** (1:335) |

P1, P3 and P4 are severely imbalanced. P2 is not — because it is a one-class
problem where imbalance is structurally irrelevant (explained below).

---

## 2. The strategy: cost-sensitive learning, not resampling

**Every deployed model that needs it is trained with inverse-frequency class
weights rather than resampled data.** This was a deliberate choice, and in P1 it
is no longer only an argument — `preprocess.py` implements SMOTE and
undersampling too, and `train_rf.py` trains all four on the same split so the
reasoning below can be checked against numbers (see
`P1_INTRUSION_YASH.md` §5, and `artifacts/reports/p1_rf_imbalance_sweep*.json`).
The measured outcome: SMOTE and class weighting are within 0.0002 F1 of each
other, undersampling is the only strategy that produces false positives, and the
tie breaks toward weighting for the reasons that follow.

```mermaid
flowchart TD
    A["Imbalanced training set"] --> B{"How to correct it?"}
    B -->|"Resample:<br/>SMOTE / oversample"| C["Invent synthetic minority rows"]
    B -->|"Reweight:<br/>class_weight='balanced'"| D["Keep every real row,<br/>change its cost in the loss"]

    C --> C1["Synthetic network flow =<br/>packet counts that no<br/>real capture produced"]
    C --> C2["Duplicates leak across<br/>CV folds -> inflated scores"]
    C --> C3["Changes the base rate -><br/>predicted probabilities<br/>no longer calibrated"]

    D --> D1["Same decision boundary shift"]
    D --> D2["No fabricated evidence"]
    D --> D3["Threshold stays meaningful<br/>for alert-budget tuning"]

    C1 --> E["Rejected"]
    C2 --> E
    C3 --> E
    D1 --> F["Adopted"]
    D2 --> F
    D3 --> F

    style E fill:#7f1d1d,color:#fff
    style F fill:#14532d,color:#fff
```

**Why resampling is the wrong tool for security data specifically:**

1. **SMOTE interpolates between feature vectors.** A synthetic point halfway
   between two SSH flows has a packet count, duration and IAT that no real TCP
   session could produce. You would be teaching the model to detect an artefact.
2. **Oversampling duplicates leak.** A duplicated row landing in both train and
   test inflates every score. This is already the #1 risk in P3 (near-duplicate
   malware families), so adding synthetic duplication would compound it.
3. **It destroys calibration.** P4's entire operational value is the
   threshold sweep — "how many alerts per day for what recall?". Resampling
   changes the base rate, so predicted probabilities stop meaning anything and
   that table becomes fiction.

Class weighting achieves the same boundary shift by making one minority error
cost as much as ~73 (P1) or ~334 (P4) majority errors, without inventing data.

### Where it is applied

| Model | Mechanism |
|---|---|
| P1 Random Forest | `class_weight="balanced_subsample"` |
| P1 LSTM | `BCEWithLogitsLoss(pos_weight = n_neg/n_pos)` |
| P2 Isolation Forest / OCSVM | *not applicable* — trained on benign only |
| P3 Random Forest | `class_weight="balanced"` |
| P3 XGBoost | `compute_sample_weight("balanced")` inside `BalancedXGB.fit` |
| P4 Logistic Regression | `class_weight="balanced"` |
| P4 Random Forest | `class_weight="balanced_subsample"` |

> **Note on P3's XGBoost.** XGBoost has no `class_weight` parameter; the
> equivalent is per-row `sample_weight`, which must be recomputed for each CV
> fold's training subset. It is therefore wrapped in a small `BalancedXGB`
> estimator that computes the weights inside `fit`. Without this the 8-sample
> `miner` class is effectively ignored and the RF-vs-XGB comparison is unfair.

### The second half of the answer: report accuracy, but never lead with it

Reweighting fixes *training*. **Evaluation** is fixed by reporting everything and
being careful about which number is the headline.

**Every model in the project writes the same metric block** via
`common/evaluate.py` — accuracy, precision, recall, F1, ROC-AUC, false-positive
and false-negative rate, a full per-class `classification_report`, and a
**confusion matrix** as both JSON and a PNG. That is 65 model reports and 49
confusion matrices under `artifacts/reports/`, including the streaming detector,
the three continual-learning strategies and the four adversarial conditions.

Accuracy is therefore always available — it is simply never the headline:

- P1/P4 lead with **precision, recall, F1, ROC-AUC and false-positive rate**.
  P4's Logistic Regression is 99.70% "accurate" — and predicting *everyone is
  innocent* scores the identical 99.70%. The metric cannot tell them apart.
- P3 reports **macro-F1**, which averages per-class, so the 8-sample `miner`
  class counts as much as the 163-sample `banker` class.
- P4 adds an **alert-budget curve** (alerts/day vs recall) and **per-user recall**
  (23/25 insiders caught at 3.2 alerts/day) — the metrics an actual SOC would
  commission.
- Splits are **stratified** (P1, P3) so the minority class appears in test at all.

---

## 3. Per-dataset preprocessing

### P1 — CIC-IDS2017 (`practicals/p1_intrusion/prepare.py`)

```mermaid
flowchart TD
    A["Tuesday-WorkingHours.csv<br/>445,909 flows x 85 cols"] --> B["Strip leading spaces<br/>from every column name"]
    B --> C["Keep BENIGN + SSH-Patator<br/>drop FTP-Patator<br/>437,971 flows"]
    C --> D["Set aside context cols<br/>for dashboard replay"]
    D --> E["DROP LEAKY IDENTIFIERS<br/>Flow ID, src/dst IP,<br/>ports, timestamp"]
    E --> F["Coerce to numeric<br/>replace Infinity -> NaN"]
    F --> G["Drop 10 constant columns<br/>68 features remain"]
    G --> H["Median-impute NaN"]
    H --> I["p1_ssh_bruteforce.parquet<br/>437,971 x 68"]
    I --> J["Stratified 70/30 split"]
    J --> K["RF: class_weight balanced"]
    J --> L["LSTM: sort by host+time,<br/>windows of 10 flows,<br/>StandardScaler fit on TRAIN only"]

    style E fill:#7c2d12,color:#fff
```

**The critical step is dropping the identifiers.** All SSH-Patator traffic
originates from one attacker IP, so a model keeping `Source IP` scores ~100% by
memorising an address. That number would be a lie. Ports go too — destination
port 22 alone would trivially identify the attack class.

`Flow Bytes/s` contains `Infinity` for zero-duration flows (divide-by-zero in the
CICFlowMeter export); these become NaN and are median-imputed.

**Scaler discipline:** the LSTM's `StandardScaler` is fit on the training split
only, then applied to test. Fitting on all data first leaks test statistics.

---

### P2 — CIC-Bell-DNS-EXF-2021 (`practicals/p2_anomaly/prepare.py`)

```mermaid
flowchart TD
    A["Benign + Light + Heavy<br/>attack captures"] --> B["Read stateless view<br/>757,211 queries x 14"]
    A --> C["Read stateful view<br/>262,105 records x 10"]

    B --> D["Replace inf, median-impute,<br/>clip to +/-1e12"]
    C --> D
    D --> E["Drop 15 constant cols<br/>from stateful"]

    B --> F["WINDOWING<br/>sort by capture + time,<br/>50 consecutive queries"]
    F --> G["mean / std / max per feature<br/>+ queries_per_second"]
    G --> H["15,140 windows x 44"]

    E --> I["Three feature views"]
    H --> I

    I --> J["Train on BENIGN ONLY"]
    J --> K["QuantileTransformer<br/>fit on train benign"]
    K --> L["Calibrate threshold on a<br/>separate benign slice<br/>at 5% FPR"]
    L --> M["Evaluate on<br/>benign + exfil"]

    style F fill:#14532d,color:#fff
    style J fill:#1e3a8a,color:#fff
```

**Imbalance is structurally irrelevant here.** These are one-class detectors: they
train on benign traffic *only* and never see an attack label. There is no minority
class during training, so there is nothing to reweight. That is precisely what
makes the method a zero-day detector.

What replaces class weighting is **threshold calibration**. The alert threshold is
chosen on a *held-out benign slice* to admit exactly 5% false positives — never on
the test set, which would be scoring on the answers.

**Four preprocessing decisions did all the work:**

1. **Windowing** (the single biggest gain in the whole project): per-query F1
   0.12 → windowed F1 0.9867. A single DNS query is weak evidence; sustained runs
   of long, numeric-heavy subdomains at high query rate are not.
2. **QuantileTransformer instead of StandardScaler.** These are heavy-tailed count
   features. Mean/std scaling leaves outliers that dominate the RBF kernel and
   tree splits; rank-mapping to a normal distribution makes the benign region
   compact, which is exactly what one-class methods need.
3. **`sld` excluded from the model, but used for counting.** It is the
   second-level domain — an identifier, not a measurement — so both detectors
   were splitting on it. It is still needed in memory to count how many distinct
   domains each window touches, then dropped before the parquet is written.
4. **Collection columns parsed, not coerced.** `distinct_ip`, `distinct_domains`,
   `unique_ttl`, `unique_asn` and `unique_country` are **Python reprs of
   collections** — `"set()"`, `"{'AS15169'}"`,
   `"{'172.217.1.174': {'google.com'}}"`. Running `pd.to_numeric` over them turns
   every value into NaN, which then gets median-filled into one constant, which
   is exactly why they were first written off as useless. `parse_collections()`
   counts them properly, which is what makes the brief's "number of unique IP
   addresses and domains" and "average and variance of TTL" real features at all:

   | Feature | Benign | Exfiltration |
   |---|---|---|
   | `ttl_mean` | 92.8 | 11.5 |
   | `ttl_variance` | 3.50 | 0.002 |
   | distinct domains / 50-query window | 12.5 | 3.5 |

   `distinct_ip` is the one genuine casualty — it is `set()` in every row.
   An ablation in `train_iforest.py` then measures what they are worth:
   **slightly negative** (windowed 0.9866 → 0.9808), because exfiltration sits
   *below* normal on all of them and a one-class detector scores distance from
   normal. They are kept because the brief names them; the cost is 0.006 F1.

---

### P3 — Android malware corpus (`prepare.py` → three extraction passes)

`python -m practicals.p3_malware.prepare` runs `extract_static.py`,
`extract_dynamic.py` and `extract_deep.py` in order, each as its own process so
memory is fully returned between passes. Add `--skip-deep` for the two fast ones.

The passes run in parallel across the 317 archives, with the **number of workers
chosen from free RAM** rather than from the 24 CPU cores — an unlimited pool was
what used to exhaust memory. See [MEMORY_AND_RUNNING.md](MEMORY_AND_RUNNING.md).

```mermaid
flowchart TD
    A["317 AES-encrypted zips<br/>2018-2022"] --> B["pyzipper decrypt<br/>password: infected"]
    B --> C["APK bytes IN MEMORY<br/>never written to disk"]
    C --> D["Androguard parse manifest"]
    C --> E["Read classes.dex bytes"]

    D --> F["permissions, activities,<br/>services, receivers,<br/>min/target SDK"]
    E --> G["scan 37 API markers,<br/>dex entropy, size ratio"]
    E --> H["extract URLs, IP literals,<br/>C2 host hints"]
    D --> I["intent-filter actions<br/>-> autostart triggers"]

    F --> J["STATIC view<br/>606 x 136"]
    G --> J
    H --> K["DYNAMIC view<br/>606 x 43"]
    I --> K

    J --> L["Join on sha256<br/>drop 7 duplicate hashes"]
    K --> L
    L --> M["HYBRID view<br/>602 x 179"]

    A --> N["family name from zip<br/>-> taxonomy.py<br/>-> 7 categories"]
    N --> M

    style C fill:#7c2d12,color:#fff
    style L fill:#14532d,color:#fff
```

**Preprocessing decisions:**

- **Permission encoding:** only permissions seen in ≥5 APKs are kept (80 of them),
  as a binary matrix. Rarer ones are noise at n=606.
- **De-duplication on `sha256`:** 7 identical APKs are republished under multiple
  family archives. Left in, the join fans out *and* the same sample lands on both
  sides of a CV split.
- **Weak labels:** 283 families with a median of ONE sample makes family
  classification unlearnable, so families are mapped to 7 behavioural categories
  by an explicit keyword table (`taxonomy.py`). These are derived from family
  names, **not vendor ground truth** — state that in the write-up.

**Imbalance handling here is two-part:** class weights (above) *plus*
`StratifiedGroupKFold`, which holds out **whole families** so near-duplicate
samples cannot straddle a split. The gap between random and grouped CV
(0.70 → 0.49 macro-F1) is the honest measure of that leakage.

---

### P4 — CERT r4.2 (`practicals/p4_insider/prepare.py`)

```mermaid
flowchart TD
    A["logon.csv 58MB"] --> F["Aggregate to USER-DAY"]
    B["device.csv 29MB"] --> F
    C["file.csv 193MB"] --> F
    D["email.csv 1.3GB<br/>chunked"] --> F
    E["http.csv 14.5GB<br/>28.4M rows streamed<br/>in 400k-row chunks"] --> F

    F --> G["Outer-join all five<br/>330,285 user-days"]
    G --> H["Fill missing with 0<br/>= no activity that day"]

    I["answers/r4.2-1,2,3<br/>72 insiders"] --> J["(user, date) pairs<br/>986 malicious"]
    J --> K["Label user-days"]
    H --> K

    K --> L["PER-USER Z-SCORES<br/>vs that employee's<br/>own baseline"]
    L --> M["Join LDAP role"]
    M --> M2["PEER-GROUP Z-SCORES<br/>vs others with the<br/>same job title<br/>+ role_drift"]
    M2 --> N["p4_user_days.parquet"]

    N --> O["CHRONOLOGICAL split<br/>first 70% of calendar"]
    O --> P["LogReg + RF<br/>class_weight balanced"]
    P --> Q["Threshold sweep<br/>alerts/day vs recall"]

    style E fill:#7c2d12,color:#fff
    style L fill:#14532d,color:#fff
    style M2 fill:#14532d,color:#fff
    style O fill:#1e3a8a,color:#fff
```

**Preprocessing decisions:**

- **The user-day is the unit of analysis**, because that is the unit an
  investigator works with: "what did this employee do on this date?"
- **14.5 GB streamed, never loaded.** `http.csv` is read in 400,000-row chunks,
  reduced to per-user-day counts on the fly, and partial results are folded
  together every 8 chunks to keep memory flat. Peak memory for the whole P4
  pass is **2.1 GB** — see [MEMORY_AND_RUNNING.md](MEMORY_AND_RUNNING.md).
- **External mail counted vectorised.** Every address contains exactly one `@`,
  so `count("@") - count("dtaa.com")` gives the number of outside recipients
  without a Python loop over millions of rows (verified identical to the loop
  on 300,000 rows).
- **Per-user z-scores** are the most important feature engineering step. A
  director downloading 200 files is normal; an analyst doing it is not.
  Z-scoring each behaviour against *that employee's own history* is what lets one
  model serve 1,000 employees. Raw counts alone would just rank people by job role.
- **Peer-group z-scores** answer the brief's actual example, *"an HR employee
  accessing R&D files"*. That is not a deviation from the person's own history —
  a patient insider's personal baseline drifts with them. It is a deviation from
  what others with the **same LDAP role** do, so every behaviour is z-scored a
  second time against the role population (`zrole_*`), plus `role_drift` /
  `role_drift_max` summarising how far this person's habits sit from their
  colleagues'. `role_drift` became the model's **strongest coefficient (+3.18)**.
  The role string itself is never a feature — only deviation from it — so the
  model cannot learn "engineers are suspicious".
- **Missing = 0**, correctly: no row in `device.csv` for a user-day genuinely
  means they connected no USB device that day.
- **Chronological split, not random.** Insider campaigns unfold over months; a
  random split would train on the end of an incident and test on its beginning —
  a subtle but total leak.

---

## 4. Summary table

| Aspect | P1 | P2 | P3 | P4 |
|---|---|---|---|---|
| Rows in → out | 445,909 → 437,971 | 757,211 → 15,140 windows | 620 APK → 602 | 28.4M events → 330,285 |
| Features built | 79 (incl. 11 per-minute rates) | 43 windowed / 15 stateful | 136 static + 43 dynamic + 475 deep | 46 (incl. 8 self + 10 peer z-scores) |
| Headline accuracy | 1.0000 (RF) | 0.9822 (windowed OCSVM) | 0.5897 (hybrid RF, grouped CV) | 0.9970 (LogReg) — same as doing nothing |
| Leakage control | drop identifier cols | threshold on held-out benign | group-by-family CV | chronological split + causal-baseline audit |
| Missing values | median impute | median impute + clip | zero-fill | zero = no activity |
| Scaling | StandardScaler (LSTM) | QuantileTransformer | none (trees) | StandardScaler (LogReg) |
| Imbalance | class weights + `pos_weight` | n/a (one-class) | class weights + macro-F1 | 10:1 undersampling + alert budget |
| Resampling used | **none** | **none** | **none** | **none** |

---

## 5. Honest gaps

1. **No resampling comparison was run.** The argument above is principled but not
   empirical for this data. A defensible extension is a small ablation on P1:
   unweighted vs `balanced` vs SMOTE, reporting F1 and calibration error.
2. **P3's `miner` (8) and `ransomware` (14) classes are too small** for their
   per-class scores to be trustworthy, whatever the weighting.
3. **CERT r4.2 is synthetic**, so its "normal" behaviour is generated and real
   false-positive rates would be higher.
