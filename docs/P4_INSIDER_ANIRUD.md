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

CERT r4.2 contains 1,000 employees over 17 months with **70 planted insiders**
across three scenarios:

| Scenario | Insiders | Behaviour |
|---|---|---|
| 1 | 30 | Logs in after hours, uses removable drives, uploads to wikileaks.org, then leaves |
| 2 | 30 | Surfs job sites, then steals data on a thumb drive before resigning |
| 3 | 10 | Sysadmin plants a keylogger, hijacks supervisor's account, sends mass email |

70 answer files, but **72 distinct user IDs** appear in the malicious events —
the extra two are the **supervisors whose accounts the scenario-3 sysadmins
hijacked**. They are victims rather than perpetrators, and that distinction
explains this practical's worst scenario score (§5).

> Viva script with the twelve standard questions:
> **[VIVA_P4_ANIRUD.md](VIVA_P4_ANIRUD.md)**.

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

    N --> O["CHRONOLOGICAL split 60/10/30<br/>train · validation · test"]
    O --> P["Logistic Regression<br/>10:1 undersampling<br/>← the deliverable"]
    O --> Q["Random Forest<br/>← accuracy ceiling"]

    O --> R["VALIDATION<br/>imbalance strategy, C,<br/>and the alert threshold"]
    R --> P
    R --> Q

    P --> S["Per-alert explanations<br/>→ dashboard"]
    P --> T["TEST, opened once<br/>budget curve · per-scenario recall<br/>stability · leakage audit"]
    Q --> T

    style E fill:#7c2d12,color:#fff
    style L fill:#14532d,color:#fff
    style M2 fill:#14532d,color:#fff
    style O fill:#1e3a8a,color:#fff
    style R fill:#1e3a8a,color:#fff
```

**The five modules** — each runnable on its own, mirroring P1 and P2:

| Module | Does |
|---|---|
| `prepare.py` | 16 GB of raw logs → 330,285 user-days (~25 min) |
| `preprocess.py` | chronological 60/10/30 split, causal baselines, imbalance strategies |
| `train_logreg.py` | the deliverable: strategy sweep, budget curve, coefficients |
| `train_rf.py` | the accuracy ceiling |
| `evaluate.py` | test window, budget curve, per-scenario recall, diagnostics |

**Run it:**
```bash
python -m practicals.p4_insider.prepare   # ~25 min, streams 16 GB (once)
python -m practicals.p4_insider.train     # ~40 s, everything else
python -m practicals.p4_insider.evaluate --stability --audit-leakage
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
the **strongest single coefficient in the whole model** (+3.18). The LDAP role is
itself never used as a feature — only deviation from it — so the model cannot
learn "engineers are suspicious".

---

## 5. Results

Test window **2010-12-07 → 2011-05-17**: 98,729 user-days, 296 malicious,
25 insiders. Opened once, after every choice was fixed on validation.

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | Avg prec | Insiders |
|---|---|---|---|---|---|---|---|
| **Logistic Regression** *(deliverable)* | 0.9970 | 0.4971 | 0.8682 | **0.6322** | **0.9800** | 0.7183 | **23/25** |
| Random Forest *(ceiling)* | 0.9981 | 0.6188 | 0.9764 | 0.7575 | 0.9930 | 0.9709 | 25/25 |
| *predict-nobody-is-an-insider* | **0.9970** | 0 | 0 | 0 | 0.5000 | 0.0030 | **0/25** |

**Confusion matrices** (`p4_*_confusion.png`), at **3.2 and 2.9 alerts/day**:

| Logistic Regression | pred. normal | pred. insider |   | Random Forest | pred. normal | pred. insider |
|---|---|---|---|---|---|---|
| **actual normal** | 98,173 | 260 |   | **actual normal** | 98,255 | 178 |
| **actual insider** | **39** | 257 |   | **actual insider** | 7 | 289 |

### 🔑 Read the third row of that table first

> Predicting **"nobody is ever an insider"** scores **99.70% accuracy**.
> This model scores **99.70% accuracy**.
>
> They match to four decimal places. One of them catches 23 insiders; the other
> catches none.

That is why `evaluate.py` scores the do-nothing baseline as a **third competitor**
rather than mentioning it in a footnote, and why accuracy is reported here but
never quoted. Judge this practical on **ROC-AUC 0.9800**, per-user recall and the
alert-budget curve. See [WHY_THESE_SCORES.md](WHY_THESE_SCORES.md).

### The headline metric — per-user recall

> **23 of the 25 insiders in the test window (92%) were flagged at least once.**

Catching every day of a campaign is not the job; catching the *person* is. An
investigator who gets one true alert about an employee pulls the rest of their
history themselves.

The two missed: **FAW0032**, a hijacked supervisor account (see below), and
**KLH0596**, whose entire campaign is one day on which they made 1 USB
connection and 2 web requests — there is no anomaly there to find.

### Recall by planted scenario — and the one interesting failure

| Scenario | Users | User-days | Day recall |
|---|---|---|---|
| 1 — after-hours + USB + wikileaks | 7/8 | 15/20 | 75.0% |
| 2 — job sites + bulk thumb-drive theft | **13/13** | 239/268 | 89.2% |
| 3 — sysadmin keylogger + account hijack | 3/4 | 3/8 | **37.5%** |

Scenario 3 looks like a failure and is not. Its four test users are **two
perpetrators and two victims**:

| User | Role in the story | Off-own-PC logons | USB | Hack sites | Caught |
|---|---|---|---|---|---|
| MSO0222 | the sysadmin | 5 | 2 | 2 | ✅ *p = 1.000* |
| JLM0364 | the sysadmin | 4 | 2 | 5 | ✅ *p = 1.000* |
| FAW0032 | hijacked supervisor | 0 | 0 | 0 | ❌ *p = 0.011* |
| FBA0348 | hijacked supervisor | 0 | 0 | 0 | ✅ *(1 of 2 days)* |

**Both actual perpetrators were caught at probability 1.000, on the day they
downloaded the keylogger.** The misses are compromised accounts whose own
aggregated behaviour is — correctly — all zeros. The answer key labels the
victim's account; the anomaly lives in the attacker's. This is a labelling
artefact meeting the limits of a user-day aggregate: the real giveaway is *which
machine the supervisor's login came from*, a per-event fact that aggregating to a
day destroys.

### The alert-budget curve — the table for management

The threshold is not 0.5. It is set so the model emits about **5 alerts a day** —
one analyst's morning — and it is derived on **validation**, never on test. Every
row below re-derives its threshold the same way.

| Budget/day | Actual | TP | FP | FN | Precision | Recall | F1 | Insiders |
|---|---|---|---|---|---|---|---|---|
| 1 | 0.6 | 86 | **17** | 210 | **0.8350** | 0.2905 | 0.4311 | 20/25 |
| **5 ← deployed** | **3.2** | 257 | 260 | 39 | 0.4971 | 0.8682 | **0.6322** | **23/25** |
| 10 | 7.0 | 273 | 868 | 23 | 0.2393 | 0.9223 | 0.3800 | 23/25 |
| 20 | 15.2 | 278 | 2,192 | 18 | 0.1126 | 0.9392 | 0.2010 | 23/25 |
| 50 | 42.3 | 284 | 6,563 | 12 | 0.0415 | **0.9595** | 0.0795 | 23/25 |

**Look at the last column.** Going from 5 to 50 alerts a day — **13× the analyst
workload** — buys 27 more malicious user-days and **not one additional insider**.
That is the argument for the operating point.

### Two diagnostics that check our own work

**Can the explanation be said out loud?** (`--stability`) The deliverable is a set
of signed weights, so they are refit on 30 bootstrap resamples of the training
slice and checked for sign agreement. **Almost every top weight is 100% stable**;
`email_bytes` at 87% is not, so it is not quoted. The `role_drift` / `role_drift_max`
pair (+3.18 / −2.40) is collinear by construction — mean and max of the same
drift vector — so L2 splits weight between them; the pair is stable, neither
member should be read alone.

**Did the baselines cheat?** (`--audit-leakage`) `prepare.py` z-scores against a
user's *entire* history, which on 12 March includes 13 March. `preprocess.py
--causal` rebuilds every baseline from strictly prior days using running sums:

| Baselines | Recall | Precision | Avg precision | Insiders |
|---|---|---|---|---|
| Full-period *(shipped)* | 0.8682 | 0.4971 | 0.7183 | 23/25 |
| **Causal, past-only** | 0.8277 | 0.4479 | 0.6816 | **24/25** |

**The shortcut was worth almost nothing**, and the deployment-realistic version
catches one *more* insider. The result survives being made honest.

### The figures

`evaluate.py` writes nine charts into `artifacts/reports/`, all regenerated on
every run so they cannot drift from the numbers above:

| Figure | Shows |
|---|---|
| `p4_model_comparison.png` | The accuracy paradox — three models, four metrics |
| `p4_alert_budget.png` | Precision/recall vs alert volume, insiders caught below |
| `p4_coefficients.png` | **Signed** coefficients, diverging from zero |
| `p4_scenario_recall.png` | Per-scenario recall, users vs user-days |
| `p4_alert_timeline.png` | The alert queue day by day, true stacked on false |
| `p4_score_distribution.png` | Class separation before any threshold |
| `p4_pr_curves.png` | Precision-recall, log precision against the 0.3% base rate |
| `p4_coefficient_stability.png` | Bootstrap sign agreement *(`--stability`)* |
| `p4_leakage_audit.png` | Full-period vs causal baselines *(`--audit-leakage`)* |

The palette is checked for colour-vision deficiency in OKLab rather than picked
by eye, and the check changed a decision: "caught vs missed" as green/red
measures **ΔE 4.1 under deuteranopia**, so those states use a blue/red pair
(ΔE 21.6) and every bar is directly labelled. `p4_coefficients.png` exists
because the shared `common/evaluate.py` importance chart plots **|coefficient|**
— right for a forest, but it discards the sign, which is the only reason a
linear model is worth deploying here.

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
⚠ insider — conf 99.8%   XAA0104 · 2010-04-30
   usb_distinct_pcs        value 1.00   contribution +2.865
   z_file_events           value 1.86   contribution +2.301
   z_usb_connects          value 2.37   contribution +1.811
   z_email_ext_recipients  value 1.82   contribution +1.225
```

That reads as *"a USB stick used on a machine this person does not normally
touch, file copying 1.9σ above their own baseline, USB use 2.4σ above it, and
unusual external mail"* — a sentence an investigator can act on and a lawyer can
examine.

**The cost of that choice, stated plainly.** The Random Forest is trained purely
as an **accuracy ceiling**, and it beats the linear model: F1 **0.7575 vs
0.6322**, average precision **0.9709 vs 0.7183**, **25/25 insiders to our 23/25**.
That gap is the price of interpretability and it is not zero. It is still the
right trade for a system whose output is an accusation against a named employee —
and the forest's importances are **unsigned** anyway, so it can say a behaviour
mattered but not whether more of it is worse.

### Strongest learned risk indicators

| Feature | Coefficient | Sign stability |
|---|---|---|
| `role_drift` | **+3.18** | 100% |
| `role_drift_max` | −2.40 | 100% |
| `email_count` | +2.06 | 100% |
| `usb_distinct_pcs` | +1.88 | 100% |
| `email_ext_recipients` | −1.65 | 100% |
| `http_visits` | −1.55 | 100% |
| `zrole_file_events` | −1.34 | 100% |
| `z_http_visits` | +1.31 | 100% |
| `z_logon_after_hours` | +0.71 | 93% |

**`role_drift` dominating is the headline.** "This person does not work like their
colleagues" outweighs every raw count — which is precisely the signal sir's
HR/R&D example describes, and it only exists because of the peer-group baseline.

`usb_distinct_pcs` being strong is scenario 3 exactly: the sysadmin who moves
between machines and logs into his supervisor's PC.

**Read `http_visits` −1.55 alongside `z_http_visits` +1.31.** Absolute browsing
volume is mildly *protective*; browsing unusually much **for you** is the tell.
That contrast is the per-user baseline earning its place, visible directly in the
coefficients.

**And read the `role_drift` pair with care.** +3.18 against −2.40 looks
contradictory. They are the mean and the max of the same drift vector, so they
are strongly collinear and L2 splits the weight between them as a ± pair. The
pair is stable under bootstrapping and the net effect is "drifting from your peer
group raises your score"; neither member means anything quoted alone. That is the
honest limit of reading individual coefficients off a correlated feature set.

---

## 7. Class imbalance & leakage control

**0.30% positive rate (1 in 335).** Unweighted, a model predicts "innocent"
forever and scores 99.70%. Four strategies were **measured on validation** rather
than argued about:

| Strategy | C | Avg precision | ROC-AUC | **Recall @ budget** |
|---|---|---|---|---|
| none | 1.0 | **0.7915** | 0.9440 | 0.7955 |
| class_weight | 0.01 | 0.4260 | 0.9663 | 0.6534 |
| **undersample ← chosen** | **1.0** | 0.6609 | 0.9773 | **0.8182** |
| smote | 0.1 | 0.5367 | 0.9597 | 0.7330 |

The two metrics **disagree**: average precision picks `none`, recall-at-budget
picks `undersample`. Recall-at-budget wins the argument because **AP integrates
over every threshold, including extreme-recall settings this detector will never
run at**. Once you have committed to an alert budget, the honest selection metric
is performance *at that budget*.

**SMOTE was implemented and measured, not dismissed** — and it has a conceptual
problem here beyond its score. What is the midpoint between two insider days?
Interpolating a scenario-1 day (after-hours logon, wikileaks) with a scenario-3
day (keylogger, mass email) invents an employee who did a bit of both, which no
scenario produces. P1's network flows are physical measurements where
interpolation means something; a user-day is a mixture of three unrelated
storylines.

**Chronological split, not random.** Insider campaigns unfold over weeks; a
random split would train on day 3 of a campaign and test on day 2 — a subtle but
total leak. The split is **60 / 10 / 30** by calendar, and the middle slice
exists so that the imbalance strategy, `C` and above all the **threshold** are
chosen without ever looking at the test set.

**Baseline leakage, measured.** See §5 — the full-period z-scores do use future
days, and `--audit-leakage` shows it was worth about 0.04 recall.

---

## 8. Files

| Path | Purpose |
|---|---|
| `practicals/p4_insider/prepare.py` | 16 GB of logs → 330,285 user-days |
| `practicals/p4_insider/preprocess.py` | Split, causal baselines, imbalance strategies |
| `practicals/p4_insider/train_logreg.py` | The deliverable: sweep, budget curve, coefficients |
| `practicals/p4_insider/train_rf.py` | The accuracy ceiling |
| `practicals/p4_insider/evaluate.py` | Test window, scenario recall, stability, leakage audit |
| `practicals/p4_insider/plots.py` | The nine figures `evaluate.py` writes |
| `practicals/p4_insider/train.py` | Orchestrator for the four above |
| `artifacts/features/p4_user_days.parquet` | The feature table |
| `artifacts/models/p4_logistic_regression.joblib` | Deployed model + scaler + threshold |
| `artifacts/reports/p4_summary.json` | Every number in this document |
| `dashboard/app.py` → `explain_linear()` | Per-alert contribution breakdown |

## 9. Limitations

1. **CERT r4.2 is synthetic.** Its "normal" behaviour is generated, so real-world
   false-positive rates would be higher and messier. No public real-world insider
   dataset exists, and for privacy reasons none ever will.
2. **The user-day is the wrong unit for account hijacking.** Aggregating to a day
   destroys *which machine a login came from*, which is the only clue in
   scenario 3's compromised-account cases (§5). A per-event or per-session model
   would catch them.
3. **Email/file *content* is unused.** All three logs carry topic keywords; NLP
   over them (sentiment for disgruntlement, document sensitivity) is the obvious
   extension.
4. **`psychometric.csv` is unused** — deliberately. CERT's own readme says the
   OCEAN scores would be latent in a real deployment, so a model needing them
   cannot ship; and building an accusation partly out of a personality score is a
   system that should not exist.
5. **Labels are per user-day.** An insider's "quiet" days inside a campaign window
   count as malicious, which understates precision somewhat.
6. **Two features the brief names do not exist in this data** — "failed access
   attempts to restricted folders" (nothing in these logs marks an action as
   denied) and USB *byte* volume (`file.csv` records filenames, not sizes). Both
   are substituted and documented in §4 rather than fabricated.
