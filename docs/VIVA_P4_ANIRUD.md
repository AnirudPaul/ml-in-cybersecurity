---
layout: default
title: Viva Prep — P4 Insider Threat Detection (Anirud)
---

# Viva Prep — Practical 4: Insider Threat Detection
### Anirud · Abnormal employee behaviour on CERT r4.2

> **How to use this.** Twelve questions in Dr. Hemraj's order, each answered the
> way you should say it out loud, with the exact number to quote. Everything here
> comes from `artifacts/reports/p4_*.json` — nothing is estimated. Section 13 is
> the Kali command sheet for the live demo, section 14 the likely follow-ups.
>
> Deep detail lives in **[P4_INSIDER_ANIRUD.md](P4_INSIDER_ANIRUD.md)**. This is
> the viva script.
>
> **The one-line summary of your practical:** *P1, P2 and P3 all hunt outsiders
> and malicious code. P4 hunts a person who is allowed to be there. Nothing they
> do breaks a rule, so the only evidence is that they are behaving unlike
> themselves — and unlike their colleagues.*

---

## 1. Where did you get the dataset?

The **CERT Insider Threat Test Dataset**, release **r4.2**.

| | |
|---|---|
| **Produced by** | **CERT Division, Software Engineering Institute (SEI), Carnegie Mellon University** |
| **Built with** | **ExactData, LLC** (the synthetic-data house that generated the logs) |
| **Funded by** | **DARPA**, under the **ADAMS** programme (Anomaly Detection at Multiple Scales) |
| **Download page** | <https://kilthub.cmu.edu/articles/dataset/Insider_Threat_Test_Dataset/12841247> (CMU KiltHub) |
| **Project site** | <https://insiderthreat.cert.org> · <https://resources.sei.cmu.edu> |
| **Reference paper** | Glasser & Lindauer, *Bridging the Gap: A Pragmatic Approach to Generating Insider Threat Data*, IEEE Security & Privacy Workshops (WRIT), 2013 |
| **Licence** | Free for research; ExactData licence bundled as `license.txt` in the release |
| **Deposit README** | generated 2020-09-29 by Hannah Gunderman (CMU) |

**What it actually is.** A complete synthetic company — **"DTAA"**, 1,000
employees — instrumented for **17 months, January 2010 to May 2011**. Every
logon, USB insertion, file copy, email and web request in the organisation was
generated, and then a red team **planted insiders inside it**.

**Why it has to be synthetic — say this before he asks.** There is no public
real-world insider dataset and there never will be one. Publishing 17 months of
1,000 named employees' web history, email and file access, with a note saying
which of them turned out to be a thief, is illegal in every jurisdiction that
matters and would be indefensible even if it were not. CERT's answer was to
simulate the organisation and inject known ground truth. That is a genuine
limitation of my results (§10), and it is also the only reason a labelled
insider dataset exists at all.

**Why this dataset for this brief.** The brief asks for "malicious actions by
authorised users (e.g. data theft)" and names CERT explicitly. r4.2 is the
**"dense needle"** release — the authors deliberately packed in far more insider
incidents than a real company would have, precisely so that there is enough
positive data to train on. Even so it is only **0.30% positive**, which is the
central difficulty of the practical (§5).

---

## 2. What is inside the dataset?

### The releases

The download contains **ten releases** — `r1`, `r2`, `r3.1`, `r3.2`, `r4.1`,
**`r4.2`**, `r5.1`, `r5.2`, `r6.1`, `r6.2` — plus a shared `answers.tar.bz2`.
They differ in company size, duration, and how many insiders are planted.
**I used r4.2** and §3 says why.

### The files inside r4.2 — all CSV, ~16 GB total

No PCAPs here, unlike Yash's P1 and Liza's P2. These are **application and host
logs**, the kind a SIEM collects, not packet captures.

| File | Size | One row = | Columns |
|---|---|---|---|
| **`http.csv`** | **14.5 GB** (~28.4 M rows) | one web request | `id, date, user, pc, url, content` |
| **`email.csv`** | 1.3 GB | one message sent | `id, date, user, pc, to, cc, bcc, from, size, attachments, content` |
| **`file.csv`** | 193 MB | **one file copied to removable media** | `id, date, user, pc, filename, content` |
| **`logon.csv`** | 58 MB | one logon or logoff | `id, date, user, pc, activity` |
| **`device.csv`** | 29 MB | one USB connect/disconnect | `id, date, user, pc, activity` |
| **`psychometric.csv`** | 44 KB | one employee | `employee_name, user_id, O, C, E, A, N` (Big-5 personality) |
| **`LDAP/*.csv`** | small | one employee, one month | `employee_name, user_id, email, role, business_unit, functional_unit, department, team, supervisor` — **18 monthly org-chart snapshots** |

### The ground truth — the `answers/` folder

| Item | Contents |
|---|---|
| `answers/insiders.csv` | Master list of every incident across all releases: dataset, scenario number, user, start and end timestamp |
| `answers/scenarios.txt` | Plain-English description of the five red-team scenarios |
| `answers/r4.2-1/` | **30 files** — one per scenario-1 insider |
| `answers/r4.2-2/` | **30 files** — one per scenario-2 insider |
| `answers/r4.2-3/` | **10 files** — one per scenario-3 insider |

So r4.2 contains **70 planted insiders**. Each answer file lists the *exact
malicious events* for that person — the individual logon, device, http and email
records — not just a date range.

> **A precise detail worth volunteering.** 70 answer files, but **72 distinct
> user IDs** appear inside the events. The extra two are the **supervisors whose
> accounts the scenario-3 sysadmins hijacked**. They are victims, not
> perpetrators, and that distinction turns out to explain my worst scenario score
> (§9). Knowing this shows you actually read the answer keys.

### The three scenarios planted in r4.2

| # | Insiders | The story |
|---|---|---|
| **1** | 30 | A user who never worked late or used USB **starts logging in after hours, using a removable drive, and uploading to wikileaks.org** — then resigns. |
| **2** | 30 | A user **surfs job sites** and solicits a competitor, then **steals data on a thumb drive** at a much higher rate than normal before leaving. |
| **3** | 10 | A **disgruntled sysadmin downloads a keylogger**, carries it on a thumb drive to **his supervisor's machine**, then next day **logs in as the supervisor and sends an alarming mass email**. |

*(Scenarios 4 and 5 exist in `scenarios.txt` but are only planted in r5/r6.)*

---

## 3. Which files are you training on, and why?

**Five behavioural logs, plus LDAP for context, plus `answers/` for labels.**

| File | Used? | Why |
|---|---|---|
| `logon.csv` | ✅ | The brief's **"files accessed after hours"** — timestamps are the only source of after-hours behaviour, and scenario 1 turns on it |
| `device.csv` | ✅ | The brief's **"volume of data copied to USB"** — every scenario ends with a thumb drive |
| `file.csv` | ✅ | **In r4.2 every row is a copy to removable media.** This *is* the data-theft channel |
| `http.csv` | ✅ | wikileaks (scenario 1), job boards (scenario 2), keylogger downloads (scenario 3) |
| `email.csv` | ✅ | External recipients and attachments — the second exfiltration channel; the mass email is scenario 3's payload |
| `LDAP/*.csv` | ✅ **context only** | Gives each user's **job role**, used to build the peer group. **The role is never itself a feature** — see §4 |
| `answers/r4.2-{1,2,3}/` | ✅ **labels** | The 70 answer files become 986 malicious `(user, date)` pairs |
| `psychometric.csv` | ❌ | The Big-5 personality scores. Excluded on purpose — see below |
| `content` columns | ❌ | The free-text keyword blobs in http/email/file. Excluded — see below |
| Releases r1–r3, r5, r6 | ❌ | See below |

**Why r4.2 and not another release.** It is the **"dense needle"** dataset: 70
insiders across 3 scenarios instead of one or two incidents total. r1 and r2 have
a *single* insider each — you cannot train a supervised classifier on one
positive example. r5/r6 add scenarios but are larger still, and r4.2 already
costs 25 minutes to featurise.

**Why I dropped `psychometric.csv`, even though it would probably help.** The
CERT readme itself says these scores *"would be latent in a real deployment"* —
no company has Big-5 personality scores for its staff. A model that needs them
cannot be deployed. There is also a squarer objection: building an accusation
against an employee partly out of a **personality score** is exactly the kind of
system that should not exist. Excluding it costs me some accuracy and I would
make the same call again.

**Why I dropped the `content` columns.** Every http, email and file row carries a
space-separated bag of topic keywords. It is real signal and using it is the
obvious extension (§10). I left it out because it would have meant NLP on top of
a 14.5 GB file, and because the brief's named features are all behavioural.

---

## 4. What features and labels does it have, and which did you use?

### The unit of analysis: the **user-day**

The raw logs are *events*. No model can consume 28 million rows of URLs, and more
importantly no *investigator* thinks in events. They ask **"what did this
employee do on this date?"** So all five logs are collapsed into **one row per
(user, date)** — 1,000 employees × ~500 working days = **330,285 user-days**.

This is the single most important design decision in the practical, and it is
worth saying out loud that it is a choice with a cost — see the scenario-3
discussion in §9.

### The label

The raw CSVs have **no label column**. The label is built from `answers/`: every
`(user, date)` pair appearing in any of the 70 answer files is malicious.

**986 malicious user-days out of 330,285 = 0.2985%, or 1 in 335.**

| Scenario | Malicious user-days | Users |
|---|---|---|
| 1 | 85 | 30 |
| 2 | **861** | 30 |
| 3 | 40 | 12 |

Note how lopsided that is: scenario 2 (bulk thumb-drive theft over weeks) is 87%
of all positive data, while scenario 3 is 40 days total. Any single number I
report is mostly a statement about scenario 2, which is why §9 breaks it down.

### The features — 46 of them, in three layers

**Layer 1 — raw counts per user-day (29 features).** Direct from the logs:

| Group | Features |
|---|---|
| Logon | `logon_count`, `logon_after_hours`, `logon_off_own_pc`, `logon_distinct_pcs`, `logon_first_hour`, `logon_last_hour`, `is_weekend` |
| USB | `usb_connects`, `usb_after_hours`, `usb_off_own_pc`, `usb_distinct_pcs` |
| File | `file_events`, `file_after_hours`, `file_off_own_pc`, `file_distinct_ext`, `file_docs`, `file_exe` |
| Email | `email_count`, `email_external`, `email_ext_recipients`, `email_bytes`, `email_attachments` |
| Web | `http_visits`, `http_after_hours`, `http_leak_sites`, `http_cloud_sites`, `http_job_sites`, `http_hack_sites` |

*"After hours" = outside 07:00–19:00.* The four site categories are keyword
matches on the URL: wikileaks; dropbox/drive/box/mega; job-hunt/careerbuilder/
indeed/monster/linkedin; keylogger/actualkeylogger/spectorsoft/refog/kidlogger.

**Layer 2 — per-user z-scores (8 features, `z_*`).** *This is the practical.*

> A director downloading 200 files is normal. An analyst doing it is not.

Each of the eight most telling behaviours is re-expressed as **how many standard
deviations above that employee's own historical average** this day is. Without
this, raw counts just rank employees by job, and the model "detects" being a
sysadmin. Z-scoring is what lets **one model serve 1,000 different people**.

**Layer 3 — peer-group z-scores (10 features, `zrole_*` + 2 drift).** *This is
the brief's actual example.*

The brief's case is **"an HR employee accessing R&D files"**. Layer 2 **cannot
see that**. A patient insider's personal baseline drifts along with them until
the behaviour is normal *for them*. What gives them away is deviation from **what
everyone else with the same job title does**.

So every behaviour is z-scored a *second* time against the user's **LDAP role
peer group** (42 distinct roles: ProductionLineWorker, Salesman, ITAdmin,
Scientist…), plus:

| Feature | Meaning |
|---|---|
| `role_drift` | How far this person's *habitual* behaviour sits from their role's, averaged over the eight behaviours |
| `role_drift_max` | The same, worst single behaviour — an average washes out one extreme habit |

**`role_drift` is the strongest coefficient in the deployed model (+3.18).**

### What I deliberately excluded — and this is the leakage question

| Excluded | Why |
|---|---|
| `user` | An identifier. Include it and the model memorises which 42 people were insiders in the training window. |
| `day` | Same — it would learn "December is dangerous". |
| **`role`** | **The peer group itself.** This is P4's version of Yash dropping the source IP. Left in, the model learns *"ITAdmins are suspicious"* — which is 40 people profiled by job title, not behaviour. **Only the deviation from the role is a feature; the role never is.** |
| `psychometric` scores | §3 |

---

## 5. Did you preprocess the dataset? How?

Yes — heavily, and in two scripts so the steps are separable:
**`prepare.py`** (16 GB of raw logs → the user-day table) and **`preprocess.py`**
(split, baselines, class balance).

### Stage A — `prepare.py`, the data engineering

1. **Parse the answer keys** into a set of malicious `(user, date)` pairs.
2. **Resolve each user's "own PC"** as the machine they log into most often
   (`mode` per user). Everything else is then "off own PC".
3. **Aggregate all five logs to the user-day**, counting events, after-hours
   events and off-own-PC events per group.
4. **Stream `http.csv`.** It is 14.5 GB and will not fit in a 15 GB machine's
   RAM, so it is read in **400,000-row chunks**, each chunk reduced to per-user-day
   counts immediately, and the partial summaries **folded together every 8
   chunks** so the pending list can never grow with the file. **Peak memory 2.1 GB
   for the whole 16 GB.** See [MEMORY_AND_RUNNING.md](MEMORY_AND_RUNNING.md).
5. **Outer-join the five summaries**, then **fill missing with 0** — and this
   fill is *correct*, not lazy: a user-day with no `device.csv` row genuinely had
   zero USB connections.
6. **Label**, then build the **z-scores** and **peer-group z-scores** (§4).

### Stage B — `preprocess.py`, the machine-learning preparation

**1. StandardScaler.** Fitted on the training slice only, and chosen over P2's
QuantileTransformer *specifically to protect interpretability*: after
z-scoring, a coefficient reads as "the effect of one standard deviation of this
behaviour", which is a sentence you can say in an HR meeting. A rank transform
would give better-conditioned inputs and unexplainable weights.

**2. The chronological three-way split.**

| Slice | Calendar | User-days | Malicious | Insiders |
|---|---|---|---|---|
| **train** | 2010-01-02 → 2010-10-14 | 198,649 | 514 | 42 |
| **validation** | 2010-10-15 → 2010-12-06 | 32,907 | 176 | 19 |
| **test** | 2010-12-07 → 2011-05-17 | 98,729 | 296 | 25 |

**Why not a random split — expect this question.** Insider campaigns unfold over
weeks. A random split puts day 3 of a campaign in training and day 2 in test, so
the model "predicts" an incident it was already shown. That is a total leak and
it is invisible in the metrics. Every test day here is strictly later than every
training day, which is also how the model would really be used: trained on the
past, run on tomorrow.

**Why a validation slice exists at all.** Every choice — which imbalance
strategy, which `C`, and above all **where the alert threshold goes** — is made
on validation. If you pick the threshold by watching test F1, you have fitted the
answers. Same principle as Liza's calibration slice in P2.

**3. The class-imbalance decision — measured, not asserted.** At 1 in 335 an
unweighted model can score **99.70% accuracy by predicting "innocent" forever**.
Four strategies were tried and scored on validation (§7 explains each):

| Strategy | C | Avg precision | ROC-AUC | **Recall @ budget** | Precision @ budget |
|---|---|---|---|---|---|
| none | 1.0 | **0.7915** | 0.9440 | 0.7955 | 0.5283 |
| class_weight | 0.01 | 0.4260 | 0.9663 | 0.6534 | 0.4340 |
| **undersample ← chosen** | **1.0** | 0.6609 | 0.9773 | **0.8182** | **0.5434** |
| smote | 0.1 | 0.5367 | 0.9597 | 0.7330 | 0.4868 |

> **The interesting bit, and a good thing to volunteer.** The two metrics
> **disagree**. Average precision picks `none`; recall-at-budget picks
> `undersample`. I went with recall-at-budget because **average precision
> integrates over every threshold, including extreme-recall settings this
> detector will never be operated at.** Once you have committed to an alert
> budget, the honest selection metric is performance *at that budget*. Selecting
> on a metric that scores operating points you will never use is a common and
> quiet mistake.

**4. The threshold — an alert budget, not 0.5.** Precision at a 0.5 cut-off is
meaningless at a 0.3% base rate. Instead the threshold is set so the model
produces about **5 alerts per day**, which is:

- *An operational number.* Reviewing one flagged user-day means reading that
  employee's logons, USB events, file copies, mail and browsing — call it half an
  hour. Five is a morning's work for one analyst. Twenty is a queue nobody clears.
- *Confirmed on validation, independently.* 5/day is the **smallest budget at
  which validation F1 peaks (0.6531)**, and it is where 18 of 19 validation
  insiders are first caught.

The resulting threshold is **0.4824**, derived on validation and then frozen.

---

## 6. What algorithms did you use for preprocessing and training?

**Preprocessing algorithms**

| Algorithm | Purpose |
|---|---|
| **Chunked streaming aggregation** (400k rows, fold every 8) | Reduces 14.5 GB to per-user-day counts in 2.1 GB of RAM |
| **Mode** per user | Resolves each employee's "own PC" |
| **Per-user z-score** (standardisation against own history) | "Unusual *for this person*" |
| **Peer-group z-score** (standardisation against same-role population) | "Unusual *for this job*" — the brief's HR/R&D case |
| **StandardScaler** | Puts coefficients in comparable units so they can be read |
| **Chronological quantile split** | Prevents campaign-straddling leakage |
| **Random undersampling** (10:1) | The chosen imbalance fix |
| *(compared)* **SMOTE**, **class weighting** | Measured and rejected — §7 |
| **Percentile threshold calibration** | Converts a probability into an alert at a fixed budget |

**Training algorithms**

| Model | Role | Key settings |
|---|---|---|
| **Logistic Regression** | **The deliverable** | `C=1.0`, L2, 10:1 undersampling, threshold 0.4824 |
| **Random Forest** | **Accuracy ceiling only** | 300 trees, `min_samples_leaf=1`, `class_weight="balanced_subsample"` |

---

## 7. Explain the models and algorithms

### Logistic Regression — and why the brief is right to demand it

It takes a weighted sum of the features and squashes it through the **sigmoid**
`1/(1+e⁻ᶻ)` to get a probability between 0 and 1. Training finds the weights that
maximise the likelihood of the observed labels; L2 regularisation (`C`) pulls the
weights toward zero to stop any one behaviour dominating.

**Why it is the right model here has nothing to do with its score.** An insider
alert does not end in a firewall rule. It ends in a room with **HR and Legal**,
where the claim is that a **named employee is stealing from the company**. *"The
model said so"* is not an answer there — it is a wrongful-dismissal suit.

Because the model is linear, **every alert decomposes into named contributions**
(`contribution = z-score × coefficient`), which the dashboard prints live:

```
⚠ insider — conf 99.8%   XAA0104 · 2010-04-30
   usb_distinct_pcs      value 1.00   contribution +2.865
   z_file_events         value 1.86   contribution +2.301
   z_usb_connects        value 2.37   contribution +1.811
   z_email_ext_recipients value 1.82  contribution +1.225
```

That reads as *"a USB stick used on a machine this person does not normally
touch, file copying nearly 2σ above their own baseline, USB use 2.4σ above it,
and unusual external mail."* An investigator can act on that sentence and a
lawyer can cross-examine it. **That is the deliverable — the number is secondary.**

### Random Forest — trained on purpose, deployed on purpose *not*

Hundreds of decision trees, each grown on a bootstrap sample of the rows and a
random subset of features at each split; the forest averages their votes. The
randomness decorrelates the trees so their individual overfitting cancels.

It is here **only as a ceiling**: it answers *"how much accuracy does
interpretability cost?"* The honest answer at my operating point is **F1 0.6322
vs 0.7575 — about 0.13, and 2 insiders** (§8). That is a real cost and I report
it rather than pretending the linear model wins.

Its importances are also **unsigned**: the forest can say `z_http_visits`
mattered, not whether *more* browsing is worse. For an HR-facing accusation
that is the difference between evidence and a hunch.

### The class-imbalance techniques — all four, since he will ask

| Technique | What it does | Verdict here |
|---|---|---|
| **`class_weight="balanced"`** | Multiplies each class's contribution to the loss by the inverse of its frequency, so the 986 malicious days weigh as much as the 329,299 normal ones. No data is changed. | **Best ROC-AUC, worst recall at budget.** It optimises the whole ranking, not the top of it, and the top is all we read. |
| **Random undersampling (chosen)** | Keep every malicious day, keep only 10 normal days per malicious one, throw the rest away. | **Won on recall at budget (0.8182).** The cost is real: discarding 97% of normal days also discards most of the *variety* of normal behaviour, which is what the model needs in order not to alert on it. |
| **SMOTE** *(Synthetic Minority Over-sampling Technique)* | For each malicious user-day, find its *k* nearest malicious neighbours, pick one, and create a **new synthetic point on the line between them**. Repeat until balanced. Hand-written in `preprocess.py` — `imbalanced-learn` is not installed. | **Measured, lost.** And there is a reason beyond the score, worth saying: *what is the midpoint between two insider days?* Interpolating a scenario-1 day (after-hours logon, wikileaks) with a scenario-3 day (keylogger, mass email) invents an employee who did a bit of both — **a person no scenario produces**. P1's network flows are physical measurements where interpolation at least means something; a user-day is a mixture of three unrelated storylines. |
| **Do nothing** | — | Best average precision, and still second-best. Kept in the table because it is the honest control. |

> **Contrast with the other practicals, which he may probe.** P1 found all four
> strategies *tie* because its engineered features separate the classes outright.
> P2 structurally **cannot** have imbalance — it trains on benign data only. P4 is
> the one practical where the choice actually moves the result.

### Z-score standardisation — the technique that carries this practical

`z = (x − μ) / σ`. Ordinary standardisation, but applied **per user** rather than
per column, which changes what it means: instead of "how big is this number
compared to everyone", it asks **"how unusual is this for this person"**. Doing it
a second time per *role* asks "how unusual is this for this job". Two baselines,
two different questions, and an investigator wants both.

---

## 8. What accuracy did the models achieve, and why?

### Lead with this, before any number

> **Predicting "nobody is ever an insider" scores 99.70% accuracy.**
> **My model scores 99.70% accuracy.**
>
> **They are the same to four decimal places, and one of them catches 23 insiders
> while the other catches zero.**

That coincidence is the best thing in this practical. It is why `evaluate.py`
scores the do-nothing baseline as a **third model in the comparison table** rather
than mentioning it in a footnote. **Accuracy is reported for completeness and
never quoted.**

### The test window — 98,729 user-days, 296 malicious, 25 insiders, 2010-12-07 → 2011-05-17

| Model | Accuracy | Precision | Recall | **F1** | ROC-AUC | Avg prec | **Insiders caught** |
|---|---|---|---|---|---|---|---|
| **Logistic Regression** *(deliverable)* | 0.9970 | 0.4971 | 0.8682 | **0.6322** | 0.9800 | 0.7183 | **23/25 (92%)** |
| Random Forest *(ceiling)* | 0.9981 | 0.6188 | 0.9764 | **0.7575** | 0.9930 | 0.9709 | **25/25 (100%)** |
| *predict-nobody-is-an-insider* | **0.9970** | 0.0000 | 0.0000 | 0.0000 | 0.5000 | 0.0030 | **0/25** |

At **3.2 alerts per day**.

### Why these numbers, honestly

**Why F1 is 0.63 and not 0.99 like Yash's P1.** Three structural reasons, and
none of them is a broken model:

1. **The base rate is 1 in 335.** Even a very low false-positive rate produces
   more false alerts than true ones in absolute terms. My FPR is **0.26%** — but
   0.26% of 98,433 normal days is 260 false alarms against 296 real ones.
2. **The label is generous.** Every day inside a campaign window is marked
   malicious, including the quiet ones where the insider did nothing unusual.
   Those are unhittable by construction and they depress recall.
3. **P1 detects a port scan, which is a physical fact.** P4 detects *a person
   behaving slightly differently*, which is a judgement. The ceilings are not
   comparable and it would be dishonest to present them as if they were.

**Why ROC-AUC is 0.98 while F1 is 0.63.** These measure different things and the
gap is informative. AUC says the *ranking* is excellent — insider days are
reliably scored above normal ones. F1 says that converting that ranking into a
*decision* at a 0.3% base rate is expensive regardless of how good the ranking
is. Quote **AUC 0.9800 and per-user recall 92%**, not F1.

**Why the Random Forest wins, and why I still ship the linear model.** The gap is
real: **F1 0.7575 vs 0.6322**, average precision **0.9709 vs 0.7183**, and it
catches **25/25 insiders to my 23/25**. I am not going to hide that. The trade is
explicit: the forest is better at finding them and cannot explain any of it. For
a system whose output is *an accusation against a named employee*, the brief's
instruction to prefer interpretability is the right call — and the forest sits in
the repo as the documented price of that call.

---

## 9. Confusion matrices, TP / FP / FN / TN, and F1

`evaluate.py` prints every table in this section.

### Logistic Regression — threshold 0.4824, 3.2 alerts/day

|  | Predicted normal | Predicted insider |
|---|---|---|
| **Actual normal** | **TN = 98,173** | **FP = 260** |
| **Actual insider** | **FN = 39** | **TP = 257** |

Precision 0.4971 · Recall 0.8682 · **F1 0.6322** · FPR **0.264%** · ROC-AUC 0.9800

### Random Forest — threshold 0.0165, 2.9 alerts/day

|  | Predicted normal | Predicted insider |
|---|---|---|
| **Actual normal** | **TN = 98,255** | **FP = 178** |
| **Actual insider** | **FN = 7** | **TP = 289** |

Precision 0.6188 · Recall 0.9764 · **F1 0.7575** · ROC-AUC 0.9930

### What each cell means *in this problem*

| Term | Meaning here | Cost |
|---|---|---|
| **TP** | A genuinely malicious user-day flagged | The point of the system |
| **TN** | A normal working day correctly ignored | 98,173 days nobody was bothered about |
| **FP** | **An innocent employee's day put in front of an investigator** | Analyst time — *and* a real person quietly suspected. This is not a neutral cost |
| **FN** | Data walked out of the building and nobody saw | The reason the system exists |

### 🔑 The headline metric — per-*user* recall, not F1

> **23 of the 25 insiders in the test window (92%) were flagged at least once.**

Catching every day of a campaign is not the job. Catching **the person** is. An
investigator who gets one true alert about an employee pulls the rest of their
history themselves. F1 penalises missing day 4 of a campaign whose day 3 was
caught; the business does not.

### Recall by planted scenario — and the most interesting failure I have

| Scenario | Users caught | User-days caught | Day recall |
|---|---|---|---|
| 1 — after-hours + USB + wikileaks | 7/8 | 15/20 | 75.0% |
| 2 — job sites + bulk thumb-drive theft | **13/13** | 239/268 | 89.2% |
| 3 — sysadmin keylogger + account hijack | 3/4 | 3/8 | **37.5%** |

**Scenario 3 looks terrible. Do not apologise for it — explain it, because the
explanation is the best answer in this viva.**

The four scenario-3 "users" in the test window are **two perpetrators and two
victims**:

| User | Role in the story | Off-own-PC logons | USB | Hack-site visits | Caught? |
|---|---|---|---|---|---|
| MSO0222 | **the sysadmin** | 5 | 2 | 2 | ✅ *p = 1.000* |
| JLM0364 | **the sysadmin** | 4 | 2 | 5 | ✅ *p = 1.000* |
| FAW0032 | the hijacked supervisor | 0 | 0 | 0 | ❌ *p = 0.011* |
| FBA0348 | the hijacked supervisor | 0 | 0 | 0 | ✅ *(1 of 2 days)* |

**Both actual perpetrators were caught with probability 1.000, on the day they
downloaded the keylogger.** The misses are the *hijacked supervisor accounts* —
and from those accounts' own aggregated behaviour, **there was nothing to
detect**. All zeros. The answer key labels the compromised account as malicious,
but the anomaly lives in the *attacker's* account, not the victim's.

That is a **labelling artefact colliding with my unit of analysis**, and it is
the honest limit of a user-day aggregate model: the giveaway would be *which
machine the supervisor's login came from*, which is a per-event fact that
aggregating to a day destroys.

### The two insiders missed entirely

| User | Scenario | Why |
|---|---|---|
| **FAW0032** | 3 | The hijacked supervisor above — nothing in their own behaviour to see |
| **KLH0596** | 1 | Their campaign is **one single day**, on which they made **1 USB connection and 2 web requests**. There is no anomaly there. One USB insertion is not evidence of anything |

### The alert-budget curve — the table for management

Every threshold below is re-derived on **validation**, never on test.

| Budget/day | Actual | TP | FP | FN | Precision | Recall | F1 | Insiders |
|---|---|---|---|---|---|---|---|---|
| 1 | 0.6 | 86 | **17** | 210 | **0.8350** | 0.2905 | 0.4311 | 20/25 |
| **5 ← deployed** | **3.2** | 257 | 260 | 39 | 0.4971 | 0.8682 | **0.6322** | **23/25** |
| 10 | 7.0 | 273 | 868 | 23 | 0.2393 | 0.9223 | 0.3800 | 23/25 |
| 20 | 15.2 | 278 | 2,192 | 18 | 0.1126 | 0.9392 | 0.2010 | 23/25 |
| 50 | 42.3 | 284 | 6,563 | 12 | 0.0415 | **0.9595** | 0.0795 | 23/25 |

**Read the last column.** Going from 5 to 50 alerts a day — **13× the analyst
workload** — buys 27 more malicious user-days and **not one additional insider**.
That is the argument for the operating point, and it is the sentence to say to
management: *"three alerts a day catches 92% of your insiders; ten times the
staff catches the same 92%."*

### Diagnostic: is the explanation trustworthy? (`--stability`)

The deliverable is a set of signed weights, so I tested whether those weights are
stable: refit on 30 bootstrap resamples of the training slice and count how often
each coefficient keeps its sign.

| Feature | Coefficient | Sign agreement |
|---|---|---|
| `role_drift` | **+3.1821** | **100%** |
| `role_drift_max` | −2.4047 | 100% |
| `email_count` | +2.0591 | 100% |
| `usb_distinct_pcs` | +1.8753 | 100% |
| `email_ext_recipients` | −1.6508 | 100% |
| `http_visits` | −1.5502 | 100% |
| `z_http_visits` | +1.3139 | 100% |
| `z_logon_after_hours` | +0.7062 | 93% |
| `email_bytes` | −0.6959 | **87% ← unstable** |

**Almost every weight is 100% stable**, which is what licenses reading them out
loud in an investigation. `email_bytes` is not, so I do not quote it.

**The `role_drift` / `role_drift_max` pair is worth pre-empting.** One is +3.18
and the other −2.40, which looks contradictory. They are the **mean and the max
of the same drift vector**, so they are strongly collinear and L2 splits the
weight between them as a ± pair. The *pair* is stable and the *net* effect is
"drifting from your peer group raises your score"; neither member should be
quoted alone. That is the genuine limit of reading individual coefficients off a
correlated feature set, and it is better to say it than to be caught by it.

### Diagnostic: did the baselines cheat? (`--audit-leakage`)

**A weakness in my own pipeline that I found and measured.** `prepare.py`
z-scores each behaviour against the user's *entire* history — which on 12 March
includes 13 March. A deployed detector does not have tomorrow's data. So
`preprocess.py --causal` rebuilds every baseline from **strictly prior days
only**, using running sums, and the whole pipeline is re-scored:

| Baselines | Recall | Precision | Avg precision | Insiders caught |
|---|---|---|---|---|
| Full-period *(as shipped)* | 0.8682 | 0.4971 | 0.7183 | 23/25 |
| **Causal, past-only** | 0.8277 | 0.4479 | 0.6816 | **24/25** |

**The shortcut was worth almost nothing** — about 0.04 recall — and the
deployment-realistic version actually catches **one more insider**. So the
result survives being made honest, which is the point of running the check.
If he asks *"isn't that leakage?"*, the answer is: *yes, slightly, I measured
it, and here is the number.*

---

## 10. Challenges faced

1. **14.5 GB in one CSV.** `http.csv` will not fit in RAM. The fix was chunked
   streaming with fold-as-you-go reduction — 400,000-row chunks, partial
   summaries merged every 8 chunks, so memory tracks the number of *users*
   (a few thousand rows) rather than the size of the file. **Peak 2.1 GB for all
   16 GB of logs.** The first attempt used 2,000,000-row chunks and killed the
   machine, because the `url` column is long free text.
2. **The brief asks for two things CERT r4.2 does not contain.**
   - *"Failed access attempts to restricted folders"* — **there is no such
     record.** Nothing in these logs marks any action as *denied*. I could not
     invent it, so I substituted the nearest observable behaviour: **activity on
     a machine that is not the user's own** (`*_off_own_pc`), which is how the
     planted insiders actually reach material they have no business touching.
   - *"Volume of data copied to USB"* — `file.csv` records **which files** were
     copied but **no byte count**. I used event counts, document counts and
     extension diversity instead.
   Both substitutions are documented rather than glossed over, and being able to
   say *"the dataset does not support that feature, here is what I used instead"*
   is a better answer than a fabricated column.
3. **Getting the unit of analysis right.** Events are the wrong unit — 28 million
   of them, and no investigator thinks that way. Realising the model should
   predict *user-days* reframed the entire practical.
4. **Raw counts just rediscover job titles.** The first model was effectively a
   sysadmin detector. Per-user z-scoring fixed it; peer-group z-scoring fixed the
   subtler version, where an insider's own baseline slowly drifts to accommodate
   them.
5. **Accuracy being actively misleading.** 99.7% looked like a triumph until I
   scored the do-nothing baseline and got the *same number*. Building that
   baseline into the comparison table was the moment the practical made sense.
6. **A tie-handling bug in my own threshold code that silently blew the alert
   budget.** Taking the score at position *N* in the sorted list is the obvious
   way to hit a budget of *N* alerts, and it is wrong when scores tie. The Random
   Forest assigns probability exactly 0.0 to tens of thousands of quiet days, so
   that position landed on 0.0, and `proba >= 0.0` alerted on **the entire
   company** — a 20-a-day budget silently becoming 30,000. Found only because the
   reported precision (0.0053) was absurd. Fixed by resolving ties over *distinct*
   score values.
7. **Choosing a selection metric.** Average precision and recall-at-budget picked
   *different models*. Working out which one was right — recall-at-budget, because
   AP scores operating points this detector will never run at — took longer than
   training anything.
8. **Discovering my own baselines used future data**, and having to build the
   causal version to find out whether it mattered (it did not, much — §9).
9. **Scenario 3's "victims"** looked like a broken detector until I read the
   answer keys closely enough to see that two of the four users are hijacked
   accounts whose own behaviour is, correctly, unremarkable.

---

## 11. What did you learn?

- **Accuracy can be worthless, and I now have the cleanest possible example:**
  my model and a model that does nothing at all score **the same 99.70%**.
  Metric choice is not a formality — at a 0.3% base rate it is the whole
  experiment.
- **The features carried this practical, not the algorithm.** Raw counts detect
  job titles. Per-user z-scores detect people. Peer-group z-scores detect the
  brief's actual scenario, and `role_drift` became the strongest weight in the
  model.
- **Interpretability is a real trade with a measurable price.** F1 0.63 vs 0.76
  and 23 vs 25 insiders. Knowing the number is what makes choosing the linear
  model a decision rather than an excuse.
- **The threshold is a business decision, not a statistical one.** The whole
  operational content of this practical is one table (§9), and the row is
  management's to pick. 13× the analyst workload buys zero extra insiders.
- **Optimise for the operating point you will actually use.** Selecting on
  average precision would have shipped a worse model, because AP averages over
  thresholds nobody will ever run.
- **Check your own leakage instead of hoping.** Both the chronological split and
  the causal-baseline audit exist because the obvious implementation quietly uses
  the future.
- **Read the ground truth, not just the labels.** Scenario 3's poor score is a
  labelling artefact, and only reading the answer files revealed it.
- **The unit of analysis is a modelling decision with consequences.** Aggregating
  to user-days is what makes this tractable, *and* it is exactly why the
  account-hijack case is invisible.

---

## 12. What is insider threat detection, and why do we need it?

**Insider threat detection** is identifying **malicious or harmful actions taken
by people who are legitimately authorised to be in the system** — employees,
contractors, partners — using their own valid credentials.

**Why it is a fundamentally different problem from P1, P2 and P3:**

| | Outsider threats (P1/P2/P3) | **Insider threat (P4)** |
|---|---|---|
| The actor | Unauthorised | **Fully authorised** |
| Credentials | Stolen, forged, brute-forced | **Their own, legitimately issued** |
| The evidence | A rule was broken — bad packet, bad binary, bad domain | **No rule was broken at all** |
| Detection rests on | Signatures, payloads, protocol violations | **Behavioural deviation from a baseline** |
| Perimeter defence | Helps | **Irrelevant — they are already inside** |

**The core difficulty in one sentence:** an HR employee opening an HR file and an
HR employee opening an R&D file are *technically identical operations* — both
authenticated, both authorised, both logged as success. The only thing separating
them is **context and history**, which is why the model is built out of z-scores
against a personal and a peer baseline rather than out of rules.

**The three categories** (worth naming — he may ask):

| Type | Description | In this dataset |
|---|---|---|
| **Malicious insider** | Deliberate theft, sabotage or fraud | All three scenarios |
| **Negligent insider** | No intent — lost laptop, misdirected email, ignored policy | Not labelled here, but generates most real FPs |
| **Compromised insider** | Outsider using an employee's credentials | **Scenario 3's hijacked supervisor accounts** — exactly the case my model misses (§9) |

**Why we need it:**

1. **The perimeter cannot see it.** Firewalls, IDS and antivirus all assume the
   threat is outside. An insider is past every one of them on day one. P1 catches
   the way *in*, P2 catches data going *out*, P3 catches malicious code — **none
   of the three would raise a single alert on any of my 70 insiders.**
2. **Insiders know where the valuable data is.** An outsider has to search. An
   employee already knows which share holds the designs, and has a legitimate
   reason to be near it.
3. **It is the highest-cost breach category.** Insider incidents run longer
   before discovery than external ones, precisely because nothing about them
   looks like an attack.
4. **Data theft is usually the endgame, and it is quiet.** Scenario 2 is a thumb
   drive. No malware, no exploit, no network traffic — a USB stick and a
   resignation letter.
5. **Credential theft turns every outsider into an insider.** Once an attacker
   has valid credentials, *every* remaining detection problem is this one. That is
   why this technique matters far beyond disgruntled employees.
6. **Volume forces automation.** 330,285 user-days here for a 1,000-person
   company over 17 months. Nobody reviews that. The model's job is to reduce it to
   **three days a day** worth looking at.

**The honest limitation to state before he does.** This flags *unusual*, not
*malicious*. A promotion, a new project, a house move, an employee with a sick
relative — all produce genuine behavioural deviation and all are innocent. That
is why **260 of my 517 alerts are false**, why the alert-budget table matters so
much, and why in practice this feeds a **human investigation**, never an
automated consequence. A system that fires someone on a z-score would be
indefensible; a system that puts three days a day in front of a trained
investigator is useful.

---

## 13. Live demo on Kali — command sheet

```bash
cd ~/Documents/ML\ in\ cyber
```

### ⭐ The one to run if he asks for evaluation (≈8 seconds)

```bash
python -m practicals.p4_insider.evaluate
```

Opens the held-out test window, prints both contingency tables, per-scenario
recall, the missed insiders by name, the alert-budget curve, and the head-to-head
table **with the do-nothing baseline scored as a competitor**. Point at that last
row — it is the strongest moment in the demo.

### ⭐⭐ With both diagnostics (≈14 seconds) — the best version

```bash
python -m practicals.p4_insider.evaluate --stability --audit-leakage
```

Adds the bootstrap coefficient-stability table ("can this explanation be said out
loud in an HR meeting?") and the leakage audit ("what did the full-period
baselines buy? — almost nothing"). **Run this one if you have the time.**

### If he asks to see preprocessing (≈3 seconds)

```bash
python -m practicals.p4_insider.preprocess
```

Prints the chronological three-way split, the 1-in-335 class balance, the
do-nothing accuracy, and the ground truth broken down by scenario. Good moment to
make the "a random split would leak across a campaign" point.

```bash
# the same thing with strictly past-only baselines
python -m practicals.p4_insider.preprocess --causal
```

### If he asks to see training

```bash
# Logistic Regression - the deliverable (~15 s)
# prints the 12-row imbalance sweep, the validation budget curve, and the coefficients
python -m practicals.p4_insider.train_logreg

# a tighter alert budget, to show the threshold is a choice
python -m practicals.p4_insider.train_logreg --budget 1

# Random Forest - the accuracy ceiling (~25 s)
python -m practicals.p4_insider.train_rf

# everything: preprocess -> logreg -> forest -> evaluate (~40 s)
python -m practicals.p4_insider.train
```

### Rebuild from the raw 16 GB of logs (only if asked — ~25 minutes)

```bash
python -m practicals.p4_insider.prepare
```

Say what it is doing: streaming `http.csv` in 400,000-row chunks, folding partial
results every 8 chunks, peak 2.1 GB. **Do not start this during a viva** unless
he explicitly asks — offer the timing instead.

### The dashboard — where the interpretability argument lands

```bash
python dashboard/app.py     # http://127.0.0.1:5000
```

Open P4 and let it replay real user-days. **Every alert card shows the named
behaviours that raised the score.** This is the single best demonstration of why
the brief specifies Logistic Regression — show it if there is time.

### Proving the dataset is real, if he asks

```bash
ls -lh "Raw Datasets/CERT Database/r4.2/"
head -3 "Raw Datasets/CERT Database/r4.2/logon.csv"
cat "Raw Datasets/CERT Database/answers/scenarios.txt"
ls "Raw Datasets/CERT Database/answers/r4.2-1" | head
head -3 "Raw Datasets/CERT Database/answers/r4.2-3/"*.csv | head -20
```

### The figures — `evaluate.py` writes nine of them

Every chart below is regenerated by the evaluation command, so they always match
the numbers you just printed. **If he asks for one thing on screen, open the
first two.**

```bash
# ⭐ the accuracy paradox in one picture — three models, four metrics
xdg-open artifacts/reports/p4_model_comparison.png

# ⭐ what each alert budget buys: precision/recall above, insiders caught below
xdg-open artifacts/reports/p4_alert_budget.png

# signed coefficients — red raises the insider score, blue lowers it
xdg-open artifacts/reports/p4_coefficients.png

# recall per planted scenario — where scenario 3 falls over
xdg-open artifacts/reports/p4_scenario_recall.png

# the alert queue day by day across the test window (true vs false, stacked)
xdg-open artifacts/reports/p4_alert_timeline.png

# how separable the two classes are before any threshold
xdg-open artifacts/reports/p4_score_distribution.png

xdg-open artifacts/reports/p4_pr_curves.png                 # PR, log precision
xdg-open artifacts/reports/p4_coefficient_stability.png     # --stability
xdg-open artifacts/reports/p4_leakage_audit.png             # --audit-leakage

# plus the shared ones common/evaluate.py writes for every practical
xdg-open artifacts/reports/p4_logistic_regression_confusion.png
xdg-open artifacts/reports/p4_logistic_regression_roc.png
```

> **A detail worth volunteering if he asks about the charts.** "Caught vs missed"
> wants to be green/red. Those two measure **ΔE 4.1 under deuteranopia** — the
> commonest form of colour blindness sees one colour, so roughly 1 in 12 men
> could not read the chart. The palette was checked in OKLab rather than by eye
> and those states use a blue/red pair (ΔE 21.6) instead, with every bar directly
> labelled so nothing depends on hue alone.

### Everything else

```bash
ls artifacts/reports/p4_*
cat artifacts/reports/p4_summary.json | head -60
```

> **Before the viva:** run `evaluate --stability --audit-leakage` once so the
> numbers are fresh. If a script fails, you are almost certainly not in the
> project root.

---

## 14. Follow-up questions he is likely to ask

**"Your accuracy is 99.7%. Isn't that suspiciously high?"**
It is meaningless, and I can prove it: predicting that nobody is ever an insider
scores **the same 99.70%** and catches zero people. That row is in my output
table on purpose. Judge it on ROC-AUC 0.98, recall 0.87, and 23 of 25 insiders
caught.

**"Only 49% precision — half your alerts are wrong."**
Correct, and at a 1-in-335 base rate that is a good result, not a bad one. My
false-positive *rate* is 0.264%. In absolute terms that is 260 false alerts
against 296 true ones over five months — about **three alerts a day total**. And
the budget curve says tightening to 1 alert/day gives 84% precision but drops to
20 of 25 insiders. That trade is management's to make, not mine.

**"Why Logistic Regression when your Random Forest is clearly better?"**
Because the output is an accusation against a named employee. The forest gives a
number; the linear model gives *"USB used on a machine this person never touches,
file copying 1.9σ above their own baseline"* — which HR can act on and a lawyer
can examine. I measured the price: **F1 0.63 vs 0.76, 23 vs 25 insiders.** The
brief asks for interpretability and I think it is right, but I am not pretending
it is free.

**"How do you know your z-scores aren't cheating by using future data?"**
They were, slightly, and I measured it rather than hoping. `--audit-leakage`
rebuilds every baseline from strictly prior days using running sums. Recall goes
0.8682 → 0.8277 and it catches **one more insider**. The shortcut was worth
almost nothing.

**"Why a chronological split?"**
Insider campaigns run for weeks. A random split trains on day 3 of a campaign and
tests on day 2, so the model "predicts" what it has already seen. The leak is
total and invisible in the metrics.

**"The brief asked for failed access attempts. Where are they?"**
CERT r4.2 has no such record — nothing in these logs marks an action as denied,
so that feature cannot be computed from this data. I substituted **activity on a
machine that is not the user's own**, which is how the planted insiders actually
reach material outside their scope. It is documented, not hidden.

**"Why is scenario 3 only 37.5%?"**
Because two of its four users are **victims, not perpetrators** — hijacked
supervisor accounts. Both actual sysadmins were caught with probability 1.000 on
the day they downloaded the keylogger. From a hijacked account's own aggregated
behaviour there is genuinely nothing to see: all zeros. The anomaly lives in the
attacker's account, and aggregating to user-days destroys the one clue — *which
machine the login came from*.

**"Isn't the dataset synthetic? Does any of this transfer?"**
Yes, it is synthetic, and that is the largest caveat on my numbers. Real "normal"
behaviour is far messier, so real precision would be worse. What transfers is the
**method** — per-user and peer-group baselines, chronological evaluation, an
alert budget instead of a 0.5 threshold. Those hold regardless of the data.

**"What would you do with the psychometric scores?"**
Nothing, deliberately. CERT's own readme says they would be latent in a real
deployment, so a model needing them cannot ship. And building an accusation
against an employee partly out of a personality score is a system that should not
exist.

**"How would an insider evade your model?"**
Ramp up slowly so their personal baseline moves with them — which is exactly what
the peer-group z-scores are for, and why `role_drift` is the strongest weight.
Beyond that: stay on your own PC, stay within business hours, use approved cloud
storage rather than USB, and keep volumes near your team's median. The real
answer is that a *patient* insider is very hard to catch behaviourally, which is
why this is one control among several, not a solution.

**"What is SMOTE and why didn't you use it?"**
It creates synthetic minority examples by interpolating between a malicious point
and one of its *k* nearest malicious neighbours. I implemented and measured it; it
lost on validation. It also has a conceptual problem here: the midpoint between a
scenario-1 day and a scenario-3 day is an employee who did a bit of both, which no
scenario produces.

**"Could you combine the two models?"**
Yes — score with the forest for detection and use the linear model to *explain*
the alerts it raises. That gets 25/25 recall with a human-readable justification,
and it is the honest recommendation. I did not ship it because the brief asks for
Logistic Regression as the detector, and because an explanation generated by a
different model than the one that fired is a subtle form of dishonesty worth
being careful about.

**"How is your practical different from Liza's P2? Both detect anomalies."**
P2 is **one-class**: it trains on benign data only and never sees an attack label,
so it structurally cannot have class imbalance. P4 is **supervised** with a brutal
1-in-335 imbalance. P2 baselines the *system*; P4 baselines **each individual
person, twice** — against themselves and against their job. And P2's output is a
blocked connection; mine is a conversation with HR.

---

## Cheat sheet — numbers to have memorised

| | |
|---|---|
| Dataset | **CERT Insider Threat Test Dataset r4.2** — SEI / **Carnegie Mellon**, with **ExactData**, funded by **DARPA ADAMS** |
| Company | Fictional "DTAA", **1,000 employees**, Jan 2010 – May 2011 |
| Raw size | **~16 GB**, `http.csv` alone **14.5 GB** (~28.4 M rows) |
| Files used | logon · device · file · email · http + LDAP (context) + answers (labels) |
| Not used | `psychometric.csv`, all `content` columns |
| Insiders | **70 planted** (30 + 30 + 10) · **72 user IDs** (2 hijacked supervisors) |
| Unit | **user-day** — **330,285** rows, 46 features |
| Label | **986 malicious user-days = 0.2985% = 1 in 335** |
| Split | chronological **60 / 10 / 30** — 198,649 / 32,907 / **98,729** |
| Key features | `z_*` per-user baseline · `zrole_*` peer-group baseline · **`role_drift` = strongest coefficient +3.18** |
| Never a feature | `user`, `day`, **`role`** — only deviation from the role |
| Imbalance | **10:1 undersampling**, chosen on validation recall-at-budget |
| Threshold | **0.4824** — an **alert budget of 5/day**, set on validation |
| **LogReg (deployed)** | **F1 0.6322** · P 0.4971 · R 0.8682 · **AUC 0.9800** · TN 98,173 · FP 260 · FN 39 · **TP 257** |
| **Insiders caught** | **23 / 25 (92%)** at **3.2 alerts/day** |
| RF ceiling | F1 0.7575 · AUC 0.9930 · **25/25** — better, and cannot explain itself |
| **Do-nothing baseline** | **accuracy 0.9970 — identical to mine — catches 0** |
| Coefficient stability | **100% sign agreement** on almost every top weight |
| Leakage audit | causal baselines: recall 0.8682 → 0.8277, **24/25 insiders** |
| Missed | **FAW0032** (hijacked supervisor) · **KLH0596** (1-day campaign, 1 USB event) |
| Scenario 3 | 3/4 users — but **2/2 actual perpetrators at p = 1.000** |
| Budget curve | 5/day → 23 insiders · **50/day → still 23 insiders** |
