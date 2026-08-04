# CSD6011 — Machine Learning in Cybersecurity

Four practicals, all trained on the **real published datasets** in `Raw Datasets/`,
plus a Flask dashboard that replays real records through the trained models.

| # | Practical | Owner | Dataset | Primary model | Headline result |
|---|-----------|-------|---------|---------------|-----------------|
| P1 | Intrusion Detection | Yash | CIC-IDS2017 | Random Forest + LSTM | **F1 1.0000**, 0 false positives |
| P2 | Anomaly Identification | Liza | CIC-Bell-DNS-EXF-2021 | Isolation Forest + One-Class SVM | **F1 0.9867** (windowed) |
| P3 | Malware Classification + Hybrid | Shivom | Android Malware 2018–2022 | RF / XGBoost + CNN / LSTM / SVM | **F1 0.734** random / **0.457** grouped |
| P4 | Insider Threat Detection | Anirud | CERT r4.2 | Logistic Regression | **92% of insiders caught** at 3.2 alerts/day, AUC 0.980 |

---

## Quick start

```bash
pip install -r requirements.txt

python run_all.py                 # everything (slow: ~1 h, streams 16 GB of logs)
python run_all.py --skip-prepare  # retrain from cached features (fast)
python run_all.py p1 p4           # just some practicals

python dashboard/app.py           # http://127.0.0.1:5000
```

Generated files land in `artifacts/` (`features/`, `models/`, `reports/`).
`Raw Datasets/` is treated as strictly read-only.

> **The datasets are not in this repository.** They are ~20 GB, and one of them
> is live Android malware. Get them from their original publishers — see
> **[DATA.md](DATA.md)** — and place them under `Raw Datasets/`. Metrics,
> confusion matrices and ROC curves *are* committed under `artifacts/reports/`,
> so every result here can be read without running or downloading anything.

> **Memory.** The datasets total ~20 GB on a 15 GB machine, so nothing is ever
> loaded whole: big logs are streamed in chunks, and the APK passes size their
> worker pool from **free RAM instead of CPU count**. Peak usage is ~2 GB for the
> 16 GB CERT logs. If a run feels tight, close other apps first — see
> **[docs/MEMORY_AND_RUNNING.md](docs/MEMORY_AND_RUNNING.md)**.

---

## Layout

```
common/            paths + shared evaluation/reporting
practicals/
  p1_intrusion/    prepare.py  preprocess.py  train_rf.py  train_lstm.py
                   evaluate.py  train.py  detect_stream.py  audit_leakage.py
  p2_anomaly/      prepare.py  preprocess.py  train_iforest.py  train_ocsvm.py
                   evaluate.py  train.py
  p3_malware/      prepare.py  extract_static.py  extract_dynamic.py
                   extract_deep.py  train.py  train_deep.py  taxonomy.py
                   online.py  adversarial.py
  p4_insider/      prepare.py  preprocess.py  train_logreg.py  train_rf.py
                   evaluate.py  train.py
dashboard/         Flask app + single-page SOC console
artifacts/         features (parquet), models (joblib), reports (json + png)
```

Every practical follows the same shape: **prepare** turns raw logs into a feature
table, **train** fits models and writes a metrics report. `common/evaluate.py`
produces identical metrics, confusion matrices and ROC curves for all of them.

---

## P1 — Intrusion Detection (SSH brute force)

**Data.** CIC-IDS2017 Tuesday capture: 445,909 flows, of which 5,897 are the
SSH-Patator brute-force campaign (1.35%). FTP-Patator rows are dropped so the task
is exactly "normal vs SSH brute force".

**Two models, two views of the same traffic:**

- **Random Forest** — per-flow. Accuracy 1.0000, precision 1.000, recall 1.000,
  **zero false positives and zero false negatives** on 131,392 test flows. The
  same model without the per-minute rate features scores F1 0.9972, which is what
  those engineered features are worth.

> **A perfect score is a red flag, so it was tested as one** — deduplicated
> (F1 0.9997), stripped of the SSH-derived features (1.0000), and restricted to
> **legitimate SSH vs attacker SSH only** (1.0000). It is not leakage: Patator
> opens ~96 connections/min with a standard deviation of 10, while human SSH
> averages 4/min with a deviation of 157. **Machine-regularity is the signal.**
> Full working — and the caveats about one attacker and zero evasion — in
> **[docs/WHY_THESE_SCORES.md](docs/WHY_THESE_SCORES.md)**.
- **LSTM** — sequences of 10 consecutive flows from the same source host, because
  that is what a brute force actually looks like: one failed login is noise, forty
  in ninety seconds is an attack. F1 0.9944, AUC 1.0000.

**Design note worth defending in the viva.** Source IP, destination IP, ports,
timestamps and Flow ID are **dropped before training**. The attacker always comes
from the same address, so a model that keeps those columns scores ~100% by
memorising an IP and learns nothing transferable. Keeping them would have made the
numbers look better and the model useless.

### Deployment: does it survive real time? (`detect_stream.py`)

The brief's third step is "deploy the model to flag suspicious SSH connections in
real time", and that is a genuinely different test. `prepare.py` computes each
flow's per-minute features with `groupby.transform`, which sees the **whole
minute** — including flows that had not happened yet. A live sensor only knows the
past, so a model can quietly depend on information it will never have in production.

`detect_stream.py` replays the capture in arrival order and recomputes every rate
feature from a **trailing 60-second window**, past flows only:

| | Batch (lab) | Streaming (deployed) |
|---|---|---|
| Accuracy | 1.0000 | 0.99996 |
| F1 | 1.0000 | **0.9986** |
| Precision | 1.0000 | 0.9998 |
| Recall | 1.0000 | 0.9975 |
| False positives | 0 | **1** |

Confusion matrix over the full day (`p1_streaming_random_forest_confusion.png`):

|  | predicted benign | predicted attack |
|---|---|---|
| **actual benign** | 432,073 | **1** |
| **actual attack** | 15 | 5,882 |

**The detector survives deployment**, losing 0.0014 F1. It sustains **~8,000
flows/sec**, raises 5,882 SSH alerts across the day, and every alert points at the
real attacker (`172.16.0.1`) — first fired at 02:09, after seeing 15 SSH flows from
that host in the preceding 60 seconds.

---

## P2 — Anomaly Identification (DNS exfiltration)

**Data.** CIC-Bell-DNS-EXF-2021, benign + light/heavy exfiltration of six payload
types (audio, compressed, exe, image, text, video).

**This is one-class learning.** Both detectors train on **benign traffic only** and
never see an attack during training — that is what makes it a zero-day method: it
learns what normal looks like, so an unseen tunnelling tool still scores as an
outlier.

**Three feature views were tested, and the difference is the finding:**

| View | Unit | IF accuracy | IF F1 | OCSVM F1 |
|------|------|-------------|-------|----------|
| stateless (per query) | one DNS query | 0.508 | 0.116 | 0.118 |
| stateful (per record) | one resolver record | 0.507 | 0.117 | 0.158 |
| **windowed (50 queries)** | **behavioural window** | **0.978** | **0.9834** | **0.9867** |

The per-query views sit at ~0.50 accuracy on a balanced test set — coin-flip.

A single DNS query is genuinely weak evidence — a supervised Random Forest with
full label access only reaches AUC 0.8013 on per-query features, so the one-class
models were never going to do better. On the windowed view that same ceiling is
0.9862 and the one-class detector reaches 0.9852 — within 0.001 of a model that
saw every label. Legitimate CDN and cloud hostnames are also
long and random-looking. Exfiltration only becomes obvious **in aggregate**:
sustained runs of long, numeric-heavy subdomains at high query rate. Windowing
also produces exactly the "average and variance" features the brief asks for.

The windowed One-Class SVM detects **99.2–100% of every payload type** at a 4.6%
false-positive rate; the Isolation Forest is 0.003 F1 behind it.

**Two other decisions that mattered:**
- `sld` is the second-level domain — an identifier, not a measurement — so it is
  excluded from the model, but it *is* used to count how many distinct domains a
  window touches.
- Alert thresholds are calibrated on a **held-out benign slice** to hit a 5%
  false-positive budget — never on the test set.

### The brief's named features: recovered, then measured

`distinct_ip`, `distinct_domains`, `unique_ttl`, `unique_asn` and `unique_country`
look constant, and were originally written off as useless. They are not. They
arrive as **Python reprs of collections** — `"set()"`, `"{'AS15169'}"`,
`"{'172.217.1.174': {'google.com'}}"` — and `pd.to_numeric` silently turned every
one of them into `NaN`, which then got median-filled into a single value. Parsing
them properly (`prepare.py`, `COLLECTION_COLS`) makes them real:

| Feature | Benign | Exfiltration |
|---|---|---|
| `ttl_mean` | 92.8 | **11.5** |
| `ttl_variance` | 3.50 | **0.002** |
| distinct domains per 50-query window | 12.5 | **3.5** |
| queries per distinct domain | 4.3 | **16.0** |

That is the brief's "unique domains" and "average and variance of TTL" genuinely
computed, and the separation is real. **`distinct_ip` is the one exception — it
is empty in every single row, so it is honestly unusable.**

**But measuring them is the interesting part.** An ablation (in `train.py`,
reported to `p2_summary.json`) shows they make the detector slightly *worse*:

| View | Without brief features | With them |
|---|---|---|
| windowed | F1 0.9866 | 0.9808 |
| stateful | F1 0.1506 | 0.1069 |

**Why:** exfiltration sits *below* normal on all of them — fewer domains, lower
TTL, no resolving ASN. A one-class detector scores **distance from the normal
region**, and "lower than typical but still inside the range" does not read as an
outlier. The entropy, length and query-rate features already capture the same
tunnel behaviour, so the new columns are largely redundant. They are kept anyway —
the brief names them, and the cost is 0.006 F1.

---

## P3 / P4 — Malware Classification and the Hybrid Approach

**Data.** 620 APKs from the 2018–2022 Android malware repositories, AES-encrypted
(`infected`). 606 unique after de-duplication; 602 carry all three feature views.

**Why categories, not families.** The corpus has **283 families with a median of
one sample each** — family classification is not learnable. The brief asks for
malware *types* anyway, so `taxonomy.py` maps families to seven behavioural
categories (banker, spyware, adware, fraud/SMS/phishing, dropper, ransomware,
miner) via an explicit, auditable keyword table. These are **weak labels derived
from family names**, not vendor ground truth — say so in the write-up.

**Static half** (`extract_static.py`): permissions, dangerous-permission count,
manifest structure, SDK versions, dex entropy, package layout, and 37 dangerous
API markers scanned directly out of the dex string table.

**Dynamic half** (`extract_dynamic.py`): autostart triggers, C2 endpoints
(embedded URLs, hard-coded IP C2, Telegram/Firebase/pastebin), persistence and
evasion surface, obfuscation indicators.

**Deep half** (`extract_deep.py`): the dex is actually disassembled and the call
graph resolved, so a feature means "this app contains an instruction that invokes
`TelephonyManager.getDeviceId()`" rather than "that string appears somewhere". It
also emits the two inputs no table can carry — the API calls **in invocation
order** (for the LSTM) and the dex rendered as a **64×64 grayscale image** (for
the CNN).

> ### No sample was executed to build these features
> The brief specifies CuckooDroid / Frida / strace. **Nothing was detonated to
> produce the 602-row table** — the "dynamic" columns are *statically recovered
> behavioural indicators*: what each app is wired to do the moment it runs.
> That is behaviour-**predictive**, not behaviour-**observed**. Present it that way.
> Every APK is decrypted **into memory** and parsed there; no malware is written
> to disk by the extraction passes.
>
> A **contained sandbox does exist** for individual samples —
> `practicals/p3_malware/sandbox/`: a wiped-every-run Android emulator, Frida
> hooks on Java APIs and libc syscalls, all egress redirected to a fake internet
> on the host, and a pcap for Wireshark. It runs one APK at a time (~3 min), so
> it validates the static recovery rather than replacing it. Runbook:
> [docs/P3_LIVE_DEMO.md](docs/P3_LIVE_DEMO.md).

**The feature-fusion result (Practical 4's actual question):**

| View | RF random | RF grouped | XGB random | XGB grouped |
|------|-----------|------------|------------|-------------|
| static | 0.6952 | 0.4182 | 0.6656 | **0.4503** |
| dynamic | 0.6098 | 0.3541 | 0.6281 | 0.3435 |
| **hybrid** | 0.7001 | **0.4573** | 0.7032 | 0.4282 |
| deep | 0.6766 | 0.4143 | 0.6805 | 0.4083 |
| **hybrid_deep** | **0.7338** | 0.4547 | **0.7102** | 0.4164 |

Fusion helps on random CV (static 0.6952 → hybrid_deep **0.7338** for the RF). On
grouped CV the ordering changes: plain `hybrid` is the best RF view and `static`
is best for XGBoost, so the 475 extra deep columns do **not** improve the honest
number. **Fusion helps, but the benefit is model-dependent and small once family
leakage is removed** — do not claim it is unambiguously better.

**And the four models the brief names by hand** (`train_deep.py`, 602 samples):

| Model | Input | random | grouped |
|---|---|---|---|
| CNN | dex as a 64×64 byte image | 0.2762 | 0.1486 |
| LSTM | 512 ordered API-call tokens | 0.4376 | 0.1971 |
| SVM (RBF) | fused tabular features | 0.7054 | 0.4303 |
| **Ensemble RF + LSTM** | soft vote | 0.5480 | 0.2511 |

The CNN and LSTM are genuinely poor — 602 samples across 7 classes is far too
little to train them from scratch — and **the RF+LSTM ensemble is worse than the
RF alone** (0.2511 vs 0.4339 grouped), because averaging a strong model with a
weak one drags the strong one down. The brief asks for this ensemble; the evidence
says it does not work here, and that is what we report.

**The most important number here is the gap between the two columns.** Random CV
puts samples of the same family in both train and test, and malware families are
near-duplicates of themselves, so it leaks: 0.73. Grouped CV holds out *whole
families*: 0.45. **Quote the grouped number** — it is what you would get on a
family you have never seen. Reporting only the random number is the single most
common way malware-classification papers overstate results.

### Zero-day: how fast does the model rot? (`online.py`)

A classifier frozen at deployment decays while its lab score stays reassuringly
high. The corpus carries each sample's publication year, so the timeline can be
walked forward — train on everything up to year *t*, predict year *t+1*, where
almost every family is genuinely unseen:

| Train | Test | Frozen (2018 only) | Retrained each year | Online (`partial_fit`) |
|---|---|---|---|---|
| 2018 | 2019 | 0.2554 | 0.2554 | 0.2765 |
| 2018–19 | 2020 | 0.3228 | 0.3468 | **0.4389** |
| 2018–20 | 2021 | 0.2004 | **0.3887** | 0.3469 |
| 2018–21 | 2022 | 0.4149 | 0.3994 | **0.5111** |
| **mean** | | **0.2984** | **0.3476** | **0.3934** |

**Continual retraining is worth +0.049 macro-F1** over never updating — and note
the frozen model collapsing to 0.20 by 2021, three years after deployment. The
surprise is that the cheap **incremental SGD model beats both** (0.3934): it never
revisits old data, and the linear decision surface appears to generalise to new
families better than a forest that has memorised old ones.

### Evasion: adversarial attack and adversarial training (`adversarial.py`)

**Why not a GAN**, which the slide suggests: 602 samples is far too few to fit a
generator, and an unconstrained GAN emits feature vectors no real APK could have —
hardening against those hardens against nothing.

What actually threatens this classifier is an **add-only mimicry attack**, and the
constraint is the point: an attacker can *add* a permission, a junk API call or an
unused library, but cannot *remove* the capabilities the malware exists to use. So
binary features may be flipped 0→1 and never 1→0. Every adversarial sample
corresponds to an APK someone could really build. White-box, greedy, budget of 5
additions, evaluated on held-out families:

| Model | Clean macro-F1 | Under attack | Drop |
|---|---|---|---|
| Undefended | 0.4206 | **0.1402** | −0.2804 |
| Adversarially trained | 0.3938 | **0.2549** | −0.1389 |

**Adding an average of just 2.3 features cuts the undefended model's accuracy from
0.669 to 0.305.** Adversarial training recovers +0.115 macro-F1 under attack for a
−0.027 cost on clean data — the textbook robustness/accuracy trade, measured
rather than asserted.

---

## P4 — Insider Threat Detection

**Data.** CERT r4.2 — 1,000 employees, **28.4 M HTTP events** (14.5 GB, streamed in
chunks), plus logon, device, file and email logs, collapsed into **330,285
user-days**. Ground truth from `answers/r4.2-{1,2,3}/`: 72 insiders, 986 malicious
user-days (**0.30%**).

**Features** per user-day: after-hours logons, distinct PCs, USB connects, files
copied, document/exe counts, external email recipients and volume, and visits to
leak sites / cloud storage / job boards / keylogger sites. Plus **per-user
z-scores** — a director downloading 200 files is normal, an analyst doing it is
not, and z-scoring against each user's own baseline is what lets one model serve
the whole company.

**Two baselines, because the brief asks a specific question.** Sir's example is
*"an HR employee accessing R&D files"* — that is not a deviation from the person's
own history. A patient insider's personal baseline drifts with them until the
behaviour looks normal *for them*. It is a deviation from **what everyone else
with the same job title does**. So every behaviour is z-scored twice: against the
user's own past (`z_*`) and against their **role peer group** (`zrole_*`), plus
`role_drift`, how far this person's habits sit from their colleagues'.

It works — insiders average `role_drift` 0.51 vs 0.31 for everyone else, and
`role_drift` is the **strongest coefficient in the deployed model (+3.18)**.

**The split is chronological and three-way** (60% train / 10% validation / 30%
test). Insider campaigns unfold over weeks, so a random split would train on day 3
of an incident and test on day 2. The validation slice exists because every
choice — imbalance strategy, `C`, and above all the **alert threshold** — has to
be made without looking at the test set.

**Results** on the untouched test window (98,729 user-days, 296 malicious,
25 insiders), at **3.2 alerts/day**:

| Model | Accuracy | Recall | Precision | F1 | AUC | Insiders |
|-------|----------|--------|-----------|-----|-----|----------|
| Logistic Regression | 0.9970 | 0.8682 | 0.4971 | **0.6322** | **0.9800** | **23/25** |
| Random Forest *(ceiling)* | 0.9981 | 0.9764 | 0.6188 | 0.7575 | 0.9930 | 25/25 |
| *predict-nobody-is-an-insider* | **0.9970** | 0 | 0 | 0 | 0.5000 | **0/25** |

**Read the third row first.** Predicting that nobody is ever an insider scores
*the same accuracy to four decimal places* and catches nobody. That is why
`evaluate.py` scores it as a competitor, and why P4 is judged on per-user recall
and the alert-budget curve rather than accuracy.

**Logistic Regression is the deliverable, on purpose.** An insider alert lands in
front of HR and Legal, where "the model said so" is not an acceptable answer. The
linear model gives a signed weight per behaviour, so the dashboard explains every
alert as *"a USB stick on a machine this person never touches, file copying 1.9σ
above their own baseline"*. The Random Forest is better — F1 0.76 vs 0.63, 25/25
insiders — and that gap is the documented price of interpretability, not a
result hidden away.

**The threshold is an alert budget, not 0.5.** It is set on validation so the
model emits ~5 alerts a day, one analyst's morning:

| Budget/day | Actual | Precision | Recall | F1 | Insiders |
|-----------|--------|-----------|--------|-----|----------|
| 1 | 0.6 | **0.8350** | 0.2905 | 0.4311 | 20/25 |
| **5 ← deployed** | **3.2** | 0.4971 | 0.8682 | **0.6322** | **23/25** |
| 10 | 7.0 | 0.2393 | 0.9223 | 0.3800 | 23/25 |
| 50 | 42.3 | 0.0415 | **0.9595** | 0.0795 | 23/25 |

**13× the analyst workload buys zero additional insiders.** That is the argument
for the operating point. Two self-audits back the result up: bootstrap
**coefficient stability** (~100% sign agreement, so the explanation can be read
out in an investigation) and a **leakage audit** showing the full-period z-score
baselines were worth only ~0.04 recall over strictly past-only ones.

---

## Dashboard

```bash
python dashboard/app.py   # http://127.0.0.1:5000
```

- **Overview** — live metric tiles for all four practicals, read from
  `artifacts/reports/`. Nothing is hard-coded.
- **Per-practical tabs** — press *Start simulation* to stream real records from the
  real datasets through the trained model: SSH flows with actual source IPs, DNS
  windows with entropy and query rate, APKs with family names, user-days with the
  employee ID and date.
- Alerts the model got **wrong** are highlighted in amber against the dataset's own
  label, so the demo shows failures honestly rather than a clean highlight reel.
- P4 alerts include the **top contributing behaviours** for that specific user-day.

The replay is deliberately biased to ~35% malicious so a short demo shows
detections; the API returns that ratio in a `sampling_note` rather than hiding it.

---

## Why the scores look like this

P1 scores 100%, P3 scores 59%, and P4's 99.70% accuracy is *identical to
predicting "nobody is an insider"* — which catches nobody. All three are
explained, with the tests that back them, in **[docs/WHY_THESE_SCORES.md](docs/WHY_THESE_SCORES.md)**.

---

## Documentation

Full method write-ups with flowcharts live in **[`docs/`](docs/)**:

| Doc | Contents |
|---|---|
| [docs/PREPROCESSING.md](docs/PREPROCESSING.md) | All four datasets: cleaning, feature engineering, **class-imbalance strategy**, leakage control |
| [docs/P1_INTRUSION_YASH.md](docs/P1_INTRUSION_YASH.md) | Yash — SSH brute force |
| [docs/P2_ANOMALY_LIZA.md](docs/P2_ANOMALY_LIZA.md) | Liza — DNS exfiltration |
| [docs/P3_MALWARE_SHIVOM.md](docs/P3_MALWARE_SHIVOM.md) | Shivom — malware + hybrid fusion |
| [docs/P4_INSIDER_ANIRUD.md](docs/P4_INSIDER_ANIRUD.md) | Anirud — insider threat |
| [docs/VIVA_P4_ANIRUD.md](docs/VIVA_P4_ANIRUD.md) | **P4 viva script** — twelve questions + Kali command sheet |
| [docs/P3_LIVE_DEMO.md](docs/P3_LIVE_DEMO.md) | **Runbook for demoing P3a + P3b live** — sandbox, Frida, Wireshark, JADX |
| [docs/SANDBOX_METHODOLOGY.md](docs/SANDBOX_METHODOLOGY.md) | Dynamic analysis: observed vs statically recovered |

## Honest limitations

1. **No malware was executed to build the feature tables.** P3's corpus-wide
   dynamic features are statically recovered (see above). A contained sandbox
   (`practicals/p3_malware/sandbox/`) does detonate *individual* samples to
   validate that recovery — see [docs/P3_LIVE_DEMO.md](docs/P3_LIVE_DEMO.md) —
   but it did not produce the 602-row table.
2. **P3 labels are weak** — derived from family names via a keyword taxonomy.
3. **P3 has only 602 samples** across 7 categories; `miner` (8) and `ransomware`
   (12) are badly under-supported, and their per-class scores are unreliable.
4. **CIC-IDS2017 attacks come from a single source host**, which is why the
   identifier columns had to be dropped; a real deployment sees many sources.
5. **CERT r4.2 is synthetic.** Its "normal" behaviour is generated, so real-world
   false-positive rates would be higher.
6. **P2's per-query views genuinely do not work** (F1 ≈ 0.11). This is reported
   rather than hidden, because the contrast with the windowed view is the finding.
7. **`dropper_downloader` is essentially undetected** (2% recall) — expected, since
   a dropper reveals itself only when it downloads its payload at runtime.
8. **No resampling ablation was run.** Imbalance is handled by class weighting
   throughout; the case against SMOTE (see `docs/PREPROCESSING.md` §2) is
   principled but not empirically tested on this data.
