---
layout: default
title: Viva Prep — P1 Intrusion Detection (Yash)
---

# Viva Prep — Practical 1: Intrusion Detection
### Yash · SSH brute-force detection on CIC-IDS2017

> **How to use this.** Twelve questions in Dr. Hemraj's order, each answered the
> way you should say it out loud, with the exact number to quote. Everything here
> is taken from `artifacts/reports/*.json` — nothing is rounded up or invented.
> Section 13 has the Kali command sheet for the live demo, and section 14 has the
> follow-up questions he is likely to ask.
>
> Deep detail lives in **[P1_INTRUSION_YASH.md](P1_INTRUSION_YASH.md)**. This
> document is the viva script.

---

## 1. Where did you get the dataset?

**CIC-IDS2017**, from the **Canadian Institute for Cybersecurity (CIC)** at the
**University of New Brunswick (UNB)**, Fredericton, Canada.

| | |
|---|---|
| **Download page** | <https://www.unb.ca/cic/datasets/ids-2017.html> |
| **Published by** | Canadian Institute for Cybersecurity, UNB |
| **Authors** | Iman Sharafaldin, Arash Habibi Lashkari, Ali A. Ghorbani |
| **Reference paper** | *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization*, ICISSP 2018 |
| **Captured** | Monday 3 July – Friday 7 July 2017, five working days |
| **Licence** | Free for research use, citation of the ICISSP paper required |

**How it was built** — worth saying, because it is the answer to "is this data
realistic?":

- Two isolated networks: a **victim network** (Windows 7/8.1/10, Ubuntu, macOS
  machines plus a domain controller and web server) and an **attacker network**
  running **Kali Linux**.
- Benign traffic was **generated, not anonymised from real users** — the authors
  built a **B-Profile** system that models the HTTP, HTTPS, FTP, SSH and email
  behaviour of 25 users and replays it. This is why there is no privacy problem
  with the data, and also a limitation worth admitting (see §10).
- Attacks were launched on a published schedule, one attack family per
  day/half-day, which is how every flow has a trustworthy label.

**Why this dataset for this brief.** The practical asks for "malicious activities
in network traffic (e.g. DDoS, brute-force)". CIC-IDS2017 is the standard
academic benchmark that contains **both**, labelled, in flow form — and Tuesday's
capture holds a full SSH brute-force campaign, which is the specific attack this
practical targets.

---

## 2. What is inside the dataset?

The dataset ships in **two formats**, and knowing the difference is a likely
question:

### (a) PCAP files — the raw capture (~51 GB)

A **PCAP** ("packet capture") file is the raw, packet-by-packet recording of
everything that crossed the network interface, produced by `tcpdump`/Wireshark.
Every frame is stored with its timestamp, headers (Ethernet → IP → TCP/UDP) and
payload bytes. It is the ground truth, but it is unusable for ML directly: a
model needs one row per *connection* with fixed columns, not a stream of
variable-length packets.

You can open one in Kali with `wireshark capture.pcap` — worth mentioning that
you know this even though we did not train on PCAPs.

### (b) CSV files — flow features (~1 GB, what we actually use)

The authors ran the PCAPs through **CICFlowMeter**, their own open-source tool,
which groups packets into **bidirectional flows** (all packets sharing the same
source IP, destination IP, source port, destination port and protocol — the
"5-tuple") and computes **~80 statistical features per flow**: duration, packet
counts each way, packet-length statistics, inter-arrival times, TCP flag counts,
and so on. Each flow gets a label from the attack schedule.

**There are eight CSV files, one per capture session:**

| File | Contents |
|---|---|
| `Monday-WorkingHours.pcap_ISCX.csv` | Benign only — the clean baseline day |
| **`Tuesday-WorkingHours.pcap_ISCX.csv`** | **Brute force — FTP-Patator + SSH-Patator ← we use this** |
| `Wednesday-workingHours.pcap_ISCX.csv` | DoS/DDoS (Hulk, GoldenEye, slowloris, Slowhttptest), Heartbleed |
| `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` | Web attacks — SQL injection, XSS, brute force |
| `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` | Infiltration (Dropbox download, Cool Disk) |
| `Friday-WorkingHours-Morning.pcap_ISCX.csv` | Botnet ARES |
| `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` | Port scan |
| `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` | DDoS LOIT |

We hold all eight in `Raw Datasets/cic-ids2017/`, and `Raw Datasets/` is treated
as strictly **read-only** — nothing in the project ever writes into it.

---

## 3. Which file are you training on, and why?

**One file: `Tuesday-WorkingHours.pcap_ISCX.csv`.** 445,909 flows, 85 columns.

Its label distribution is:

| Label | Flows |
|---|---|
| BENIGN | 432,074 |
| FTP-Patator | 7,938 |
| SSH-Patator | 5,897 |

**Why Tuesday:** it is the only capture day containing the **SSH-Patator**
campaign, and the practical brief names SSH brute force specifically. Patator is
a real multi-purpose brute-forcing tool (the same one that ships in Kali), and on
this day it was run from the attacker box `172.16.0.1` against the Ubuntu server
`192.168.10.50` on port 22.

**Why we then drop FTP-Patator** (7,938 flows): the brief's task is "normal
traffic vs SSH brute force". Leaving FTP-Patator in would turn it into a
three-class problem, and worse, a model could score well by learning "Patator
tooling" in general rather than the SSH attack. Dropping it makes the question
exactly the one being asked.

**Result:** 437,971 flows — **432,074 benign vs 5,897 SSH brute force**.

**Why not merge all eight days?** Because that is a *different* practical — it
becomes multi-class attack classification, and the per-day attacks were launched
in disjoint time windows, so merging invites the model to learn "which day is
this" instead of "what does an attack look like". Multi-attack coverage is
honestly listed as future work.

---

## 4. What features and labels does it have, and which did you use?

### The label

One column, `Label`, a string: `BENIGN` / `SSH-Patator` / `FTP-Patator`. We map it
to a binary target: **1 = SSH-Patator, 0 = BENIGN**.

### Examples of the dataset's own features (CICFlowMeter output)

| Group | Example columns |
|---|---|
| **Identity (5-tuple)** | `Flow ID`, `Source IP`, `Source Port`, `Destination IP`, `Destination Port`, `Protocol`, `Timestamp` |
| **Timing** | `Flow Duration`, `Flow IAT Mean/Std/Max/Min`, `Fwd IAT Total`, `Active Mean`, `Idle Mean` |
| **Volume** | `Total Fwd Packets`, `Total Backward Packets`, `Total Length of Fwd Packets`, `Flow Bytes/s`, `Flow Packets/s` |
| **Packet size** | `Fwd Packet Length Max/Min/Mean/Std`, `Packet Length Variance`, `Average Packet Size` |
| **TCP behaviour** | `SYN Flag Count`, `RST Flag Count`, `PSH Flag Count`, `ACK Flag Count`, `Init_Win_bytes_forward/backward` |
| **Subflow / bulk** | `Subflow Fwd Bytes`, `Fwd Avg Bytes/Bulk`, `act_data_pkt_fwd` |

### What we used: **79 features = 68 kept raw + 11 engineered**

**Dropped as leaky (6 columns):** `Flow ID`, `Source IP`, `Destination IP`,
`Timestamp`, `Source Port`, `Destination Port`.

> **This is the most important design decision in the practical, so be ready to
> defend it.** In this capture every single attack comes from `172.16.0.1`. A
> model given the source IP just memorises that one address, scores ~100%, and is
> completely worthless on any other network — it has learned *who* the attacker
> was, not *what* an attack is. Removing the identifiers forces it to learn
> behaviour.

**Dropped as constant:** ~10 columns that are all-zero in this capture (the bulk
rate features), which carry no information.

**Engineered by us (11 columns)** — because the brief asks for features that a
single flow record simply does not contain. Each flow is stamped with the minute
it started, and inherits a summary of what its source host did in that minute:

| Brief asks for | Our feature(s) | Meaning |
|---|---|---|
| "failed login attempts per minute" | `src_ssh_per_min`, `src_flows_per_min`, `src_ssh_share` | CIC-IDS2017 has flows, not auth logs, so no row says "password rejected". The observable equivalent: **every rejected guess costs Patator a fresh TCP connection**, so SSH connections/minute *is* the failed-attempt rate. A human opens 1–2; Patator opens ~96. |
| "source/destination IP patterns" | `src_distinct_dst_per_min`, `src_distinct_dport_per_min`, `dst_flows_per_min`, `dst_distinct_src_per_min`, `src_target_concentration` | Fan-out separates a *scanner* (many targets) from a *brute force* (one target, hammered). These are counts of behaviour, not identity — true of any attacker on any network. |
| "session duration" | `src_mean_duration_per_min`, `src_std_duration_per_min`, `src_duration_cv` | A single duration means nothing without a baseline. Near-zero *spread* across many sessions is a script; human SSH sessions have a standard deviation larger than their own mean. |
| "packet size and protocol distribution" | already present in the raw CICFlowMeter columns we kept | — |

**Top features the trained Random Forest actually relies on** (from
`artifacts/reports/p1_random_forest_features.json`):

| Rank | Feature | Importance |
|---|---|---|
| 1 | `src_ssh_share` | 0.1820 |
| 2 | `src_ssh_per_min` | 0.1525 |
| 3 | `src_distinct_dport_per_min` | 0.0962 |
| 4 | `src_duration_cv` | 0.0752 |
| 5 | `src_std_duration_per_min` | 0.0625 |
| 6 | `Init_Win_bytes_backward` | 0.0475 |

Six of the top ten are features **we engineered**, which is the evidence that the
feature engineering did the work rather than the model.

---

## 5. Did you preprocess the dataset? How?

Yes — in two scripts, deliberately separated so each is defensible on its own:
`prepare.py` (raw CSV → clean feature table) and `preprocess.py` (split, class
imbalance, sequence building).

**Step by step:**

1. **Header cleaning.** The published CSVs have a **leading space on almost every
   column name** (`" Flow Duration"`). Every column is stripped first, otherwise
   every lookup fails.
2. **Filter to the task.** Keep `BENIGN` + `SSH-Patator`, drop `FTP-Patator`
   (445,909 → 437,971 flows).
3. **Engineer the 11 per-minute features** *before* dropping identifiers — they
   are computed *from* the IPs and timestamps, then the IPs and timestamps are
   thrown away. The behaviour survives; the identity does not.
4. **Drop the 6 leaky identifier columns** (§4).
5. **Fix infinities.** CIC-IDS2017 encodes divide-by-zero flows as the literal
   string `Infinity` in `Flow Bytes/s` and `Flow Packets/s`. These become `NaN`,
   then get filled with the column **median** (median, not mean — the mean is
   dragged by the same extreme values we are cleaning).
6. **Drop constant columns** — no variance, no information.
7. **Cast to `float32`.** Halves the memory of every intermediate copy; the models
   cast to float32 to train anyway, so nothing is lost. This matters on a 15 GB
   machine.
8. **Stratified 70/30 split**, seed 42, computed **once** in `preprocess.py` and
   cached to `p1_split.npz`, so the Random Forest and the evaluation script score
   the *same* held-out rows — otherwise you are comparing two different exams.
9. **Class-imbalance handling** — see §6 and §7.
10. **Standardisation (LSTM only).** `StandardScaler` fitted **on the training
    split only**. `Flow Duration` is in microseconds while `src_ssh_share` is a
    fraction between 0 and 1; without scaling the first dominates every gate in
    the network purely through magnitude. Trees do not need this — they split on
    thresholds, so scale is irrelevant to them.

**The split result** (`artifacts/reports/p1_preprocess.json`):

| Split | Benign | Attack | Attack % |
|---|---|---|---|
| Full | 432,074 | 5,897 | 1.35% |
| Train (70%) | 302,451 | 4,128 | 1.35% |
| Test (30%) | 129,623 | 1,769 | 1.35% |

Stratification is what keeps all three rows identical.

---

## 6. What algorithms did you use for preprocessing and training?

**Preprocessing / imbalance algorithms**

| Algorithm | Where | Purpose |
|---|---|---|
| Stratified sampling | train/test split | Keeps the 1.35% attack rate in both halves |
| Median imputation | `Infinity`/`NaN` cells | Robust to the outliers being cleaned |
| `StandardScaler` (z-score) | LSTM input | Puts microseconds and fractions on one scale |
| **Class weighting** (cost-sensitive learning) | RF + LSTM | **The one we deploy** |
| **SMOTE** (own implementation) | RF sweep | Synthetic minority oversampling — measured, not deployed |
| **Random undersampling** (3:1) | RF sweep | Measured, not deployed |
| Groupby-transform aggregation | 11 rate features | Per-host, per-minute behaviour |
| Sliding-window sequencing | LSTM input | 10 consecutive flows per host → one sample |

**Training algorithms**

| Model | Type | Unit it classifies |
|---|---|---|
| **Random Forest** (200 trees) | Supervised ensemble of decision trees | One network flow |
| **LSTM** (64 hidden units, 1 layer) | Supervised recurrent neural network | A window of 10 consecutive flows from one host |

---

## 7. Explain the models and algorithms

### Random Forest

A **decision tree** asks a chain of yes/no threshold questions — *is
`src_ssh_per_min > 40`? then is `src_duration_cv < 0.2`?* — until it reaches a
verdict. One deep tree memorises its training data (high variance).

A **Random Forest** fixes this by training **200 trees**, each on a different
**bootstrap sample** (a random sample of rows drawn with replacement) and, at
each split, allowing each tree to consider only a **random subset of features**.
The trees therefore make *different* mistakes, and averaging their votes cancels
those mistakes out. This is **bagging** — bootstrap aggregating.

**Why it fits this problem:** SSH brute force is defined by *thresholds* on a
handful of behaviours — connections per minute, session-duration spread, fan-out.
A tree is literally a stack of thresholds, so the model class matches the shape
of the problem. It also gives **feature importances**, so an alert can be
explained to an analyst: "flagged because `src_ssh_per_min` = 340" is actionable;
a neural network's logit is not.

Our settings: `n_estimators=200`, `min_samples_leaf=2` (a leaf holding a single
row can memorise one synthetic point and call it a rule),
`class_weight="balanced_subsample"`, `random_state=42`.

### LSTM (Long Short-Term Memory)

A **recurrent neural network** processes a sequence one step at a time, carrying a
hidden state forward. Plain RNNs fail on long sequences because gradients vanish.
An **LSTM cell** adds a **cell state** — a memory conveyor belt — controlled by
three learned **gates**:

- **forget gate** — how much of the old memory to discard;
- **input gate** — how much of the new step to write in;
- **output gate** — how much of the memory to expose as this step's output.

Because the cell state is carried with addition rather than repeated
multiplication, gradients survive across many steps, so the network can learn
long-range patterns.

**Why an LSTM here:** the Random Forest scores each flow independently. A single
connection to port 22 is a login, and there is no such thing as a suspicious
login. **Forty of them from one host in ninety seconds is an attack — the
sequence is the evidence.** We group flows by source host, sort by time, and cut
them into non-overlapping windows of 10; the window is labelled malicious if it
contains any attack flow. The LSTM learns the *escalating pattern* rather than
being handed a precomputed rate.

Our settings: 1 layer, 64 hidden units, dropout 0.2, `Adam` lr=1e-3, 12 epochs,
`BCEWithLogitsLoss`, classification on the final time step. Deliberately small —
41,511 sequences is not much data, and a deeper stack memorises the handful of
attacking hosts instead of the pattern.

### The class-imbalance problem, and SMOTE

> Note: the technique is **SMOTE** — *Synthetic Minority Over-sampling
> Technique* (Chawla et al., 2002). It is sometimes misheard as "SMORT".

**The problem:** 5,897 attacks in 437,971 flows = **1.35%**, a ratio of **1:73**.
A model that predicts "benign" for every single flow scores **98.65% accuracy**
and catches **zero** attacks. That number is the baseline every result here must
beat, and it is why **accuracy is never quoted alone** in this practical.

We implemented **four** strategies (in `preprocess.py`) and *measured* them
instead of asserting one:

**1. `none`** — train on the raw 1.35%. The control.

**2. Class weighting (cost-sensitive learning)** — change no data, change the
*cost*. `class_weight="balanced_subsample"` makes each minority error cost ~73
majority errors inside every bootstrap; the LSTM equivalent is
`BCEWithLogitsLoss(pos_weight = n_neg/n_pos ≈ 69)`. Without it the network
converges within one epoch to "always benign", because the loss genuinely *is*
lower there.

**3. Random undersampling (3:1)** — keep every attack flow, randomly discard
benign flows until the ratio is 3:1 (302,451 → 12,384 benign). Cheap and always
works, but it throws away 96% of real traffic, and the benign flows discarded are
exactly the odd-looking ones a detector needs to have seen in order *not* to raise
false alarms.

**4. SMOTE** — instead of duplicating minority rows (which teaches nothing new),
**synthesise** them:

1. take a real attack flow;
2. find its **k = 5 nearest neighbours** among other attack flows (Euclidean);
3. pick one neighbour at random;
4. place a new point at a **random position on the straight line between them**:
   `new = x + gap × (neighbour − x)`, with `gap` uniform in [0, 1].

The result is a *plausible* new attack flow rather than a copy, which is what
stops the trees from memorising the same rows repeated 70 times. We took the
minority to 33% of the training set (4,128 → 151,225).

We wrote SMOTE ourselves (~15 lines on `sklearn.neighbors.NearestNeighbors`)
rather than importing `imbalanced-learn` — one less dependency, and the mechanism
is the thing being examined.

> **The critical rule, and a very likely question:** resampling is applied to the
> **training split only**, *after* the split. Oversampling *before* splitting puts
> synthetic copies of training rows into the test set, the model recognises its own
> interpolations, and the score becomes meaningless. This is the single most common
> way brute-force detection results are faked.

**What the measurement showed — the honest answer.** On the **full** feature set
**all four strategies tie at F1 = 1.0000**: our engineered rate features separate
the classes outright, so imbalance handling has nothing left to fix. To get a
*readable* comparison we re-ran the sweep on the harder ablation set (raw flow
columns only, no engineered features):

| Strategy | F1 | Recall | Precision | False positives |
|---|---|---|---|---|
| **SMOTE** | **0.9974** | 0.9949 | 1.0000 | 0 |
| **class_weight** | 0.9972 | 0.9943 | 1.0000 | 0 |
| none | 0.9955 | 0.9910 | 1.0000 | 0 |
| undersample 3:1 | 0.9910 | 0.9949 | 0.9871 | **23** |

SMOTE and class weighting are within 0.0002 of each other; undersampling is the
only one that produces false positives, exactly as predicted. **We deploy class
weighting** — it ties with SMOTE while neither discarding real traffic nor
inventing flows that no TCP session ever produced.

**For the LSTM**, SMOTE is not an option at all: interpolating between two flow
*sequences* invents a timeline no host ever generated. The two available levers
are loss weighting and batch resampling (`WeightedRandomSampler`), and we measured
all three combinations:

| Balance mode | F1 | Recall | Precision |
|---|---|---|---|
| **`loss`** (pos_weight only) | **0.9944** | 1.0000 | 0.9889 |
| `sampler` (balanced batches) | 0.9916 | 0.9944 | 0.9888 |
| `both` | 0.9888 | 0.9888 | 0.9888 |

Using both applies the same 69× correction **twice** and overshoots. This is a
good thing to volunteer — it shows the sweep is real and not decoration.

---

## 8. What accuracy did the models achieve, and why?

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC |
|---|---|---|---|---|---|
| **Random Forest** (per flow) | **1.0000** | 1.0000 | 1.0000 | **1.0000** | 1.0000 |
| **LSTM** (per 10-flow window) | 0.9998 | 0.9889 | 1.0000 | **0.9944** | 1.0000 |
| **Streaming deployment** (live replay) | 0.99996 | 0.9998 | 0.9975 | **0.9986** | 1.0000 |
| *Majority baseline ("all benign")* | *0.9865* | *0* | *0* | *0* | *0.5* |

### Why the Random Forest reaches 100% — and why that is not leakage

A perfect score is more often a bug than a triumph, so we wrote
`audit_leakage.py` specifically to **try to break it**. Four tests:

| Test | Why | Result |
|---|---|---|
| 1. Baseline | Reference | F1 1.0000 |
| 2. **Deduplicated** — drop 7,677 exact duplicate flows so the same row cannot sit in train and test | Kills memorisation | F1 **0.9997** |
| 3. **Remove `src_ssh_*`** — do the SSH-derived features smuggle the dropped port back in? | Kills the port proxy | F1 **1.0000** |
| 4. **Hard negatives** — restrict to port 22 only: 2,136 *legitimate* SSH flows vs 5,897 attack SSH flows | The decisive test — real SSH vs attacker SSH | F1 **1.0000** |

The score survives all four. **The separation is real, and it is physical:**
Patator opens ~96 connections per minute with a standard deviation of 10, while
human SSH traffic has a standard deviation *larger than its own mean*. Machine
regularity is simply not something a human at a keyboard produces.

**The honest framing to give Dr. Hemraj:** the 100% is a statement about **this
capture**, not about intrusion detection in general. It is easy because the attack
is a single unmodified tool, running from one host, with default timing, against
one target. A slow attack (one guess every 30 seconds), a distributed one, or one
from a botnet would be much harder — and we say so in §10. What the 100%
legitimately proves is that the **feature engineering captured the right
behaviour**.

### Why the LSTM is *lower* (0.9944) despite being the "fancier" model

Three real reasons, and the right answer is not "we should have tuned it more":

1. **It sees less data** — 41,511 sequences instead of 437,971 flows, because 10
   flows collapse into one sample.
2. **It has a harder label** — a window is malicious if *any* of its 10 flows is,
   so windows that straddle the start and end of the attack are genuinely
   ambiguous.
3. **The Random Forest was already handed the temporal information** in the
   engineered per-minute features, so the LSTM's advantage — discovering time
   structure by itself — has nothing left to discover here.

Its **recall is 1.0000: it missed zero attack windows.** Its 2 false positives out
of 12,276 benign windows are what cost it the F1. For a SOC, a detector that
misses nothing at the cost of 2 false alarms is the *right* trade.

### Why the streaming number (0.9986) is the most meaningful one

`detect_stream.py` is the brief's third workflow step — "deploy the model to flag
suspicious SSH connections **in real time**". The batch features are computed with
`groupby.transform`, which sees the **whole minute**, including flows that had not
happened yet. A live SOC only ever knows the past. So in streaming mode every rate
feature is recomputed from a **trailing 60-second window** of flows already seen.

**F1 0.9986 streaming vs 1.0000 batch, at 6,469 flows/sec, with 1 false positive
across an entire day.** That gap is small, which proves the batch features were
not cheating — and the fact we *measured* it is the point.

---

## 9. Confusion matrices, TP / FP / FN / TN, and F1

`evaluate.py` prints all of this; the JSON files hold it permanently.

### Random Forest — 131,392 test flows

|  | Predicted benign | Predicted attack |
|---|---|---|
| **Actual benign** | **TN = 129,623** | **FP = 0** |
| **Actual attack** | **FN = 0** | **TP = 1,769** |

Precision 1.0000 · Recall 1.0000 · **F1 1.0000** · FPR 0.00000 · FNR 0.00000

### LSTM — 12,454 test windows

|  | Predicted benign | Predicted attack |
|---|---|---|
| **Actual benign** | **TN = 12,274** | **FP = 2** |
| **Actual attack** | **FN = 0** | **TP = 178** |

Precision 0.9889 · Recall 1.0000 · **F1 0.9944** · FPR 0.00016 · FNR 0.00000

### Streaming replay — all 437,971 flows, past-only features

|  | Predicted benign | Predicted attack |
|---|---|---|
| **Actual benign** | **TN = 432,073** | **FP = 1** |
| **Actual attack** | **FN = 15** | **TP = 5,882** |

Precision 0.9998 · Recall 0.9975 · **F1 0.9986**

The 15 misses are all in the **first seconds of the attack**, before the trailing
window has accumulated enough evidence — the detector needs to see ~15 SSH flows
before it fires. First alert: `172.16.0.1 → 192.168.10.50`, on 15 SSH flows in the
previous 60 seconds.

### The definitions, in this problem's language

| Term | Meaning here | Cost |
|---|---|---|
| **TP** | Attack flow correctly flagged | The detection you wanted |
| **TN** | Normal traffic correctly ignored | Silence, correctly |
| **FP** | Normal traffic wrongly flagged | **Analyst time; too many and the alert is ignored entirely** |
| **FN** | Attack flow missed | **A successful compromise nobody saw** |

- **Precision** = TP / (TP + FP) — "when it alerts, how often is it right?"
- **Recall** = TP / (TP + FN) — "of all attacks, how many did it catch?"
- **F1** = harmonic mean of the two = 2PR/(P+R). We report F1 rather than accuracy
  because accuracy is dominated by the 98.65% benign majority.
- **FPR** = FP / (FP + TN) — the number a SOC actually budgets against.

**Also in `evaluate.py`:** a **threshold sweep**. Both models output a
probability, and 0.5 is an arbitrary cut. The sweep reports precision, recall, F1
and the **concrete alert count** at thresholds 0.10 / 0.25 / 0.50 / 0.75 / 0.90,
plus the F1-optimal threshold from the full precision-recall curve. It also plots
**PR curves** (`p1_pr_curves.png`) rather than only ROC — under 1.35% positives,
ROC flatters a model because FPR divides by a huge benign count, while precision
has the alert volume in its denominator and degrades visibly.

---

## 10. Challenges faced

1. **Extreme class imbalance (1:73).** Solved with cost-sensitive learning, and
   only after building all four strategies and measuring them. The trap here is
   subtle: getting a good number is easy; knowing *why* accuracy is the wrong
   metric is the actual work.
2. **Label leakage — the biggest one.** The first instinct is to feed in all 85
   columns. Since every attack in the capture comes from a single IP, the model
   then scores ~100% by memorising `172.16.0.1` and is worthless anywhere else.
   Identifying and dropping the six identifier columns is what makes the result
   mean anything.
3. **The brief asks for a feature the dataset does not have.** "Number of failed
   login attempts per minute" cannot come from flow records — there is no auth
   log, so nothing says "password rejected". We had to find the observable
   equivalent (each rejected guess forces a fresh TCP connection → SSH
   connections/minute) and justify the substitution rather than quietly skip it.
4. **Dirty data.** Leading spaces on every column name; the literal string
   `Infinity` in `Flow Bytes/s`; ~10 all-zero columns; 7,677 exact duplicate rows.
5. **Timestamps.** The CSVs use `4/7/2017 2:09` — day-first, and 12-hour with no
   AM/PM marker, so the afternoon attack parses as 02:09. Rows that fail to parse
   would collapse into one giant `NaT` bucket and poison every per-minute count in
   it, so they are given individual throwaway minutes instead.
6. **Batch features that cannot exist in deployment.** `groupby.transform` sees the
   whole minute including the future. Discovering this and building
   `detect_stream.py` to re-measure with past-only features was the difference
   between a lab result and a deployable one.
7. **A perfect score you cannot trust.** F1 1.0000 had to be attacked before it
   could be reported, which is what `audit_leakage.py` exists for.
8. **Memory.** 445,909 × 85 with float64 intermediates on a 15 GB machine — solved
   by casting to `float32` and deleting the raw frame once features are built.
9. **Double-correcting the imbalance.** Adding a weighted sampler on top of
   `pos_weight` applied the same 69× correction twice and *dropped* the LSTM F1
   from 0.9944 to 0.9888. Found only because we swept it.

---

## 11. What did you learn?

- **Accuracy is a misleading metric on security data.** 98.65% here means "detects
  nothing". Precision, recall, F1 and FPR are the honest set.
- **Feature engineering beat model choice.** Six of the Random Forest's top ten
  features are ones we built. The ablation proves it numerically: without the
  engineered rate features, recall falls from 1.0000 to 0.9949 and 9 attacks are
  missed — same model, same data, worse features.
- **Leakage is the default outcome, not an edge case.** If you do not actively
  hunt for it, you will report it as a result.
- **A model that works in a notebook is not a deployed detector.** Batch features
  can encode the future. Only the trailing-window replay answers "does this
  survive deployment?"
- **Measure the choice instead of citing the textbook.** SMOTE is the textbook
  answer for imbalance; here it made no difference on the full feature set, and
  stacking two imbalance corrections in the LSTM actively hurt.
- **Class imbalance has more than one lever** — resample the data, or reweight the
  loss — and they are alternatives, not additions.
- **The simpler model won.** The Random Forest beat the LSTM and is faster,
  interpretable, and deployable. Complexity has to earn its place.

---

## 12. What is intrusion detection, and why do we need it?

**Intrusion detection** is the monitoring of a network or host for activity that
indicates an attack or policy violation — reconnaissance, exploitation, brute
force, malware traffic, data theft — and raising an alert when it is found. The
software that does it is an **IDS** (Intrusion Detection System); if it also
blocks the traffic, it is an **IPS** (Prevention).

**Two detection approaches:**

| | Signature-based | Anomaly-based |
|---|---|---|
| **How** | Match traffic against known attack patterns | Model normal behaviour, flag deviations |
| **Example** | Snort, Suricata rules | This practical, statistical baselines |
| **Strength** | Precise, explainable, near-zero false alarms | **Can catch attacks never seen before** |
| **Weakness** | **Blind to anything not already in the rule set** | More false alarms, needs a clean baseline |

Our detector is **supervised and behavioural**: it learns brute force from labelled
examples, but it learns the *behaviour* (connection rate, timing regularity, fan-in)
rather than a byte signature — so it generalises to a different brute-force tool,
which a signature would not.

**Why we need it:**

1. **Prevention always eventually fails.** Firewalls, patching and MFA reduce the
   attack surface; they do not eliminate it. Detection is the layer that assumes
   something got through — the core of the "defence in depth" and "assume breach"
   models.
2. **SSH brute force specifically is relentless.** Any internet-facing SSH port
   sees thousands of credential-guessing attempts a day from automated botnets. A
   single success gives an attacker a legitimate shell, after which their activity
   looks like normal administration.
3. **Dwell time is the real damage.** Breaches are measured in *how long* the
   attacker stayed undetected. Detection converts a months-long compromise into a
   minutes-long incident.
4. **Volume forces automation.** 437,971 flows is **one day, one small network**.
   No human reads that. The model's job is to reduce it to the handful of events a
   human should look at — which is exactly why FPR matters: a detector producing
   4,000 alerts a day gets switched off.
5. **Compliance and forensics.** PCI-DSS, ISO 27001, GDPR breach notification and
   SOC operations all require monitoring and an evidence trail.

**Why ML rather than a rule?** You *could* write "alert if > 50 SSH connections in
a minute". It works until the attacker uses 49, or a legitimate backup script uses
60. The model learns the *combination* — rate, plus duration regularity, plus
target concentration, plus TCP window behaviour — which is far harder to evade and
does not need a human to re-tune the threshold for every network.

---

## 13. Live demo on Kali — command sheet

Open a terminal in the project root. Everything runs from there.

```bash
cd ~/Documents/ML\ in\ cyber
```

### The one to run if he asks for the evaluation (≈3 seconds)

```bash
python -m practicals.p1_intrusion.evaluate
```

Loads the saved Random Forest and LSTM, rescores the held-out split, and prints
both confusion matrices, the metrics, the threshold sweep and the head-to-head
comparison. **Practise reading its output aloud** — every number in §8 and §9 is
in it.

### If he asks to see preprocessing (≈2 seconds)

```bash
python -m practicals.p1_intrusion.preprocess
```

Prints the class balance of the full set, the train split and the test split, then
what each of the four imbalance strategies does to the training data. Ends with
the majority-baseline line — a good moment to make the "98.65% means nothing"
point.

### If he asks to see training

```bash
# Random Forest, single strategy (~8 s)
python -m practicals.p1_intrusion.train_rf --strategy class_weight

# Random Forest, full four-way imbalance sweep + ablation — 8 forests (~80 s)
python -m practicals.p1_intrusion.train_rf

# LSTM, 12 epochs (~11 s on GPU)
python -m practicals.p1_intrusion.train_lstm

# LSTM balance-mode comparison — 4 trainings (~35 s)
python -m practicals.p1_intrusion.train_lstm --sweep
```

Everything is fast enough to run live; nothing here needs "I ran it earlier".

### The two that impress, if there is time

```bash
# Real-time deployment: replays all 437,971 flows with past-only features (~70 s)
python -m practicals.p1_intrusion.detect_stream

# "Is your 100% leakage?" — the four tests that try to break it (~25 s)
python -m practicals.p1_intrusion.audit_leakage
```

### The showstopper — a real live brute-force, caught in real time (~45 s)

This stands up a **real SSH server**, fires a **real `hydra` brute-force** at it,
and the deployed Random Forest flags the attacker live off the wire. No root, no
system service touched. Watch the red `[ALERT]` lines appear as the attack ramps.

```bash
python -m practicals.p1_intrusion.simulate_attack
```

If asked "is this just the training data again?" — no: these packets are
assembled off `lo` by `flowmeter.py` and were never in CIC-IDS2017. Be ready for
the follow-up "why isn't the score 1.0?" — because loopback has no latency and
huge TCP windows, a flow-shape domain shift that compresses the score; the
behavioural features still put the attacker 8× above any benign user, which is
what the sensor thresholds on (Section 6a of the P1 write-up). To run it against a
real interface where the native 0.5 applies:

```bash
python -m practicals.p1_intrusion.deploy_live --iface eth0 --ssh-port 22 --duration 60
```

### Rebuild from the raw CSV (only if asked — it re-reads the dataset)

```bash
python -m practicals.p1_intrusion.prepare     # raw CSV -> feature parquet
python -m practicals.p1_intrusion.train       # the whole pipeline end to end
```

### The dashboard

```bash
python dashboard/app.py     # then open http://127.0.0.1:5000
```

### Where the evidence lives

```bash
ls artifacts/reports/p1_*          # every metric, plot and JSON
cat artifacts/reports/p1_summary.json
xdg-open artifacts/reports/p1_random_forest_eval_confusion.png
xdg-open artifacts/reports/p1_pr_curves.png
xdg-open artifacts/reports/p1_random_forest_features.png
```

> **Before the viva:** run `python -m practicals.p1_intrusion.evaluate` once so
> the models are warm and you know the output has not changed. If a script fails
> in front of him, the fix is almost always that you are not in the project root.

---

## 14. Follow-up questions he is likely to ask

**"Why Random Forest and not a single decision tree / SVM / deep network?"**
A single tree overfits — the forest averages 200 of them. An SVM on 438,000 rows
with an RBF kernel is O(n²) and would take hours for no gain. A deep network
throws away the interpretability that makes an alert actionable, and we *did*
train one (the LSTM) — it scored lower.

**"What is the difference between your two models?"**
Unit of classification. The forest scores **one flow**; the LSTM scores **a window
of 10 consecutive flows from one host**. That is why their test-set sizes differ
(131,392 vs 12,454) and why you compare them on recall and alert volume rather
than raw counts.

**"Would this work on a different network?"**
The behavioural features would transfer — connections/minute and duration
regularity are properties of the *tool*, not the network. That is exactly why we
dropped the IPs. The honest caveat: the **threshold** would need re-tuning,
because a busy production server has a different baseline connection rate.

**"How would an attacker evade this?"**
Slow the attack down (one guess every 30 seconds), randomise inter-attempt timing
to break the low `src_duration_cv`, or distribute the attempts across many source
hosts so no single `src_ssh_per_min` looks high. This is the honest weakness of
rate-based detection, and the countermeasure is destination-side aggregation
(`dst_flows_per_min`, `dst_distinct_src_per_min` — which we already compute).

**"Why 10 flows per LSTM window? Why 60 seconds for streaming?"**
10 is long enough to contain a burst and short enough to keep 41,511 training
samples. 60 seconds matches the per-minute granularity of the batch features, so
the streaming comparison is like-for-like. Both are tunable, and neither was
tuned to improve the score.

**"What is a flow?"**
All packets sharing the same 5-tuple — source IP, destination IP, source port,
destination port, protocol — within a timeout. CICFlowMeter builds them
bidirectionally, so "forward" is client→server and "backward" is server→client.

**"Why is your precision-recall curve better than ROC here?"**
With 1.35% positives, FPR divides by 129,623 benign rows, so a model can look
excellent on ROC while burying the analyst. Precision has the alert count in its
denominator and degrades visibly. Both are plotted.

**"What happens if you deploy this and it produces false positives?"**
On this test set: zero for the forest, one across a whole day in streaming mode.
The threshold sweep in `evaluate.py` is exactly the tool for that conversation —
it converts a threshold into an alert count, so you can pick an operating point
against an analyst-time budget rather than guessing.

**"Did you use cross-validation?"**
A single stratified 70/30 split, cached so both models are scored on identical
rows. With 131,392 test rows the variance of the estimate is negligible; k-fold
would multiply runtime for a fourth decimal place. The more informative robustness
checks were the four leakage tests, which are stronger than k-fold because they
change the *task*, not just the sample.

**"Is this supervised or unsupervised? Could you do it without labels?"**
Supervised — every flow is labelled. Unsupervised would be one-class anomaly
detection (train on benign only, flag deviation), which is precisely what
**Practical 2** does for DNS exfiltration. Good place to hand off to Liza.

---

## Cheat sheet — numbers to have memorised

| | |
|---|---|
| Dataset | CIC-IDS2017, Canadian Institute for Cybersecurity, UNB |
| File used | `Tuesday-WorkingHours.pcap_ISCX.csv` |
| Flows after filtering | **437,971** (432,074 benign / 5,897 attack) |
| Imbalance | **1.35%**, 1:73 |
| Majority baseline | **98.65% accuracy, 0 attacks caught** |
| Features | **79** = 68 raw + **11 engineered** |
| Dropped as leaky | 6 identifier columns |
| Split | Stratified 70/30, seed 42 |
| Random Forest | **F1 1.0000** — TN 129,623 · FP 0 · FN 0 · TP 1,769 |
| LSTM | **F1 0.9944** — TN 12,274 · FP 2 · FN 0 · TP 178 |
| Streaming | **F1 0.9986** — 6,469 flows/sec, 1 FP all day |
| Top feature | `src_ssh_share` (0.1820) |
| Ablation without engineered features | F1 0.9974, 9 attacks missed |
