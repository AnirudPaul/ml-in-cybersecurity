---
layout: default
title: P4 — Insider Threat Detection
---

# P4 — Insider Threat Detection · **Anirud**

> Identify malicious actions by authorized users (e.g. data theft) — detecting
> abnormal employee file access.
> **Dataset:** CERT Insider Threat r4.2 · **Algorithm:** Logistic Regression

---

## 1. The problem

An insider already has valid credentials, so nothing they do is a "policy
violation" in the firewall sense. Detection has to rest on **behavioural
deviation**: this employee, on this day, behaved unlike themselves.

CERT r4.2 contains 1,000 employees over ~18 months with **72 planted insiders**
across three scenarios:

| Scenario | Behaviour |
|---|---|
| 1 | Logs in after hours, uses removable drives, uploads to wikileaks.org, then leaves |
| 2 | Surfs job sites, then steals data on a thumb drive before resigning |
| 3 | Sysadmin plants a keylogger, hijacks supervisor's account, sends mass email |

---

## 2. Scale of the raw data

| Log | Size | What it gives |
|---|---|---|
| `http.csv` | **14.5 GB** (28.4 M events) | web activity, leak/cloud/job sites |
| `email.csv` | 1.3 GB | recipients, external mail, attachments |
| `file.csv` | 193 MB | file copies to removable media |
| `logon.csv` | 58 MB | logon/logoff times, PCs |
| `device.csv` | 29 MB | USB connect/disconnect |
| `answers/` | — | ground truth: 986 malicious user-days |

**`http.csv` is streamed in 400,000-row chunks** and reduced to per-user-day counts
on the fly; partial results are folded together every 8 chunks so memory stays
flat. The full file is never held in RAM — the whole 16 GB of logs is processed
with a **peak of 2.1 GB**. See [MEMORY_AND_RUNNING.md](MEMORY_AND_RUNNING.md).

---

## 3. Pipeline

```mermaid
flowchart TD
    A["logon.csv"] --> F["Aggregate to USER-DAY"]
    B["device.csv"] --> F
    C["file.csv"] --> F
    D["email.csv · chunked"] --> F
    E["http.csv · 14.5 GB<br/>28.4 M rows streamed"] --> F

    F --> G["Outer-join all five<br/>330,285 user-days × 1,000 users"]
    G --> H["Missing → 0<br/>(genuinely 'no activity')"]

    I["answers/r4.2-1,2,3<br/>72 insider users"] --> J["(user, date) pairs<br/>986 malicious user-days"]
    H --> K["Label user-days"]
    J --> K

    K --> L["PER-USER Z-SCORES<br/>each behaviour vs that<br/>employee's own baseline"]
    L --> M["Join LDAP role"]
    M --> M2["PEER-GROUP Z-SCORES<br/>each behaviour vs others<br/>with the same job title<br/>+ role_drift"]
    M2 --> N[("p4_user_days.parquet")]

    N --> O["CHRONOLOGICAL split<br/>first 70% of calendar trains"]
    O --> P["Logistic Regression<br/>class_weight=balanced<br/>← the deliverable"]
    O --> Q["Random Forest<br/>← accuracy ceiling"]

    P --> R["Threshold sweep<br/>alerts/day vs recall"]
    P --> S["Per-alert explanations<br/>→ dashboard"]

    style E fill:#7c2d12,color:#fff
    style L fill:#14532d,color:#fff
    style M2 fill:#14532d,color:#fff
    style O fill:#1e3a8a,color:#fff
```

**Run it:**
```bash
python -m practicals.p4_insider.prepare   # ~25 min, streams 16 GB
python -m practicals.p4_insider.train     # ~10 s
```

---

## 4. Features

**Raw counts per user-day:** logon count, after-hours logons, distinct PCs, first/
last activity hour, weekend flag · USB connects, after-hours USB, distinct PCs ·
file events, docs, executables, distinct extensions · email count, external
recipients, bytes, attachments · HTTP visits, and visits to **leak sites**
(wikileaks), **cloud storage** (dropbox, drive), **job boards**, **keylogger sites**.

**Plus per-user z-scores** (`z_*`) for the eight most telling behaviours — the
most important engineering step in this practical:

> A director downloading 200 files is normal. An analyst doing it is not.
> Z-scoring each behaviour against **that employee's own history** is what lets a
> single model serve 1,000 people. Raw counts alone would just rank employees by
> job role, and the model would "detect" being a sysadmin.

### Plus peer-group z-scores (`zrole_*`) — the brief's actual example

The brief's case is *"an HR employee accessing R&D files"*. That is **not** a
deviation from the person's own history, and the `z_*` features above cannot see
it. A patient insider's personal baseline drifts along with them until the
behaviour is normal *for them*. What gives them away is deviation from **what
everyone else with the same job title does**.

So every behaviour is z-scored a second time against the user's **LDAP role peer
group**, plus two summary features:

| Feature | Meaning |
|---|---|
| `zrole_<behaviour>` | this user-day vs. the same-role population |
| `role_drift` | how far this person's *typical* behaviour sits from their role's, averaged |
| `role_drift_max` | the same, worst single behaviour — an average washes out one extreme habit |

Insiders average `role_drift` **0.51 vs 0.31**, and `role_drift` turns out to be
the **strongest single coefficient in the whole model** (+4.75). The LDAP role is
itself never used as a feature — only deviation from it — so the model cannot
learn "engineers are suspicious".

---

## 5. Results

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC |
|---|---|---|---|---|---|
| **Logistic Regression** | 0.9724 | 0.0942 | **0.9527** | 0.1714 | **0.9898** |
| Random Forest | 0.9995 | **0.9960** | 0.8412 | 0.9121 | 0.9896 |

**Confusion matrices** (`p4_*_confusion.png`):

| Logistic Regression | pred. benign | pred. insider |   | Random Forest | pred. benign | pred. insider |
|---|---|---|---|---|---|---|
| **actual benign** | 95,720 | 2,713 |   | **actual benign** | 98,432 | 1 |
| **actual insider** | **14** | 282 |   | **actual insider** | 47 | 249 |

The two shapes are the whole argument. The Logistic Regression raises 2,713 false
alarms but **misses only 14 malicious user-days**. The Random Forest raises 1 false
alarm and misses 47. At a 1:334 base rate, for a threat where a miss means data
walking out of the building, the first shape is the one you deploy — and the
threshold sweep below lets you slide between them.

### 🔑 The headline metric

> **24 of 25 insiders in the test window (96%) were flagged at least once.**

That is the metric that matters. You need to catch the *person*, not every single
day of their campaign — an investigator who gets one true alert about an employee
will pull the rest of their history themselves.

### The accuracy is *worse* than doing nothing — on purpose

> Predicting **"nobody is ever an insider"** scores **99.70% accuracy**.
> This model scores **97.24%**.

By accuracy alone the model is worse than useless, and that is exactly why
accuracy is reported but never quoted here. The do-nothing baseline catches
**zero** insiders; this model catches 282 of 296 malicious user-days and 24 of 25
insiders. Judge it on **ROC-AUC 0.9898**, per-user recall, and the alerts/day
curve — never on accuracy. See [WHY_THESE_SCORES.md](WHY_THESE_SCORES.md).

### Read the precision correctly

**9.4% precision is not a broken model.** At a 0.30% base rate, a small
false-positive rate still produces roughly 10 false alerts per true one. And note:
predicting *"nobody is an insider"* scores **99.70% accuracy** — which is exactly
why accuracy is not the headline here.

The operationally honest framing is the threshold sweep:

| Threshold | Alerts/day | Recall | Precision |
|---|---|---|---|
| 0.50 | 18.5 | 0.953 | 0.094 |
| 0.70 | 10.3 | 0.922 | 0.163 |
| 0.80 | 7.5 | 0.865 | 0.211 |
| 0.90 | 4.9 | 0.774 | 0.287 |
| 0.95 | 3.5 | 0.666 | 0.351 |
| 0.99 | 2.3 | 0.520 | 0.411 |

This is the table to show management: *"~7 alerts a day catches 87% of insider
activity; 2 alerts a day still catches 52%."*

### What the peer-group baseline bought

Adding the role features below roughly **halved the alert volume at higher
recall** — at threshold 0.50, from 34.9 alerts/day at 0.932 recall to **18.5 at
0.953**, with precision going 5.2% → 9.4% and ROC-AUC 0.971 → **0.990**.

---

## 6. Why Logistic Regression, when Random Forest scores better

The brief says *"Logistic Regression (interpretability matters for HR
investigations)"* — and that is exactly right.

An insider alert lands in front of **HR and Legal**, where the accusation is that a
named employee is stealing from the company. *"The model said so"* is not an
acceptable answer; it is potentially a wrongful-dismissal lawsuit.

A linear model gives a **signed weight per behaviour**, so every alert decomposes
into named contributions. The dashboard shows this live per alert:

```
⚠ insider — conf 56.6%   PNL0301 · 2010-07-27
   usb_distinct_pcs   value 1.0   weight +2.131
   http_visits        value 10.0  weight +1.669
   usb_connects       value 3.0   weight +0.862
```

That reads as *"USB device used across an unusual number of machines, elevated
browsing, three USB connects"* — a sentence an investigator can act on and a
lawyer can examine.

The Random Forest is trained purely as an **accuracy ceiling**. It has near-perfect
precision but 84% recall — it misses more insiders, and it cannot explain itself.

### Strongest learned risk indicators

| Feature | Coefficient |
|---|---|
| `role_drift` | **+4.75** |
| `email_count` | +2.62 |
| `z_logon_after_hours` | +1.84 |
| `usb_distinct_pcs` | +1.57 |
| `usb_connects` | +1.06 |
| `z_file_events` | +0.82 |
| `z_http_visits` | +0.78 |
| `z_file_off_own_pc` | +0.77 |

**`role_drift` dominating is the headline.** "This person does not work like their
colleagues" outweighs every raw count — which is precisely the signal sir's
HR/R&D example describes, and it only exists because of the peer-group baseline.

`usb_distinct_pcs` being strong is scenario 3 exactly: the sysadmin who moves
between machines and logs into his supervisor's PC.

---

## 7. Class imbalance & leakage control

- **0.30% positive rate (1:334)** — `class_weight="balanced"` on both models.
  Unweighted, the model predicts "innocent" forever and scores 99.7%.
- **No resampling.** SMOTE would destroy probability calibration, and the entire
  operational value here is the threshold sweep in §5, which depends on
  calibrated probabilities.
- **Chronological split, not random.** Insider campaigns unfold over months; a
  random split would train on the end of an incident and test on its beginning —
  a subtle but total leak. The split is at the 70th percentile of the calendar.

---

## 8. Files

| Path | Purpose |
|---|---|
| `practicals/p4_insider/prepare.py` | 16 GB of logs → 330,285 user-days |
| `practicals/p4_insider/train.py` | LogReg + RF, threshold sweep, per-user recall |
| `artifacts/features/p4_user_days.parquet` | The feature table |
| `artifacts/models/p4_logistic_regression.joblib` | Deployed model |
| `dashboard/app.py` → `explain_linear()` | Per-alert contribution breakdown |

## 9. Limitations

1. **CERT r4.2 is synthetic.** Its "normal" behaviour is generated, so real-world
   false-positive rates would be higher and messier.
2. **Email/file *content* is unused.** Both logs contain text bodies; NLP over
   them (e.g. sentiment for disgruntlement, or document sensitivity) is the
   obvious extension and is what scenario 3 really hinges on.
3. **`psychometric.csv` is unused** — the OCEAN personality scores are available
   and are a documented CERT research angle.
4. **Labels are per user-day.** An insider's "quiet" days inside a campaign window
   count as malicious, which understates precision somewhat.
