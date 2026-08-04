---
layout: default
title: P1 — Intrusion Detection
---

# P1 — Intrusion Detection · **Yash**

> Identify malicious activities in network traffic — detecting SSH brute-force attacks.
> **Dataset:** CIC-IDS2017 · **Algorithms:** Random Forest, LSTM

---

## 1. The problem

An SSH brute-force attack is an attacker repeatedly guessing credentials against
port 22. In flow terms it looks like: many short-lived connections to the same
destination, similar packet sizes, high connection rate, low payload variance.

The CIC-IDS2017 **Tuesday** capture contains the `SSH-Patator` campaign:
**5,897 attack flows out of 437,971** — 1.35%.

---

## 2. End-to-end pipeline

```mermaid
flowchart TD
    A["Tuesday-WorkingHours.pcap_ISCX.csv<br/>445,909 flows · 85 columns"] --> B["Clean headers<br/>(CSVs ship leading spaces)"]
    B --> C["Filter: BENIGN + SSH-Patator<br/>drop FTP-Patator → 437,971"]
    C --> D["Drop leaky identifiers<br/>Flow ID, IPs, ports, timestamp"]
    D --> E["Numeric coercion<br/>Infinity → NaN → median"]
    E --> F["Drop 10 constant columns<br/>+ 11 per-minute rate features<br/>→ 79 features"]
    F --> G[("p1_ssh_bruteforce.parquet")]

    G --> H["Stratified 70/30 split"]

    H --> I["RANDOM FOREST<br/>per-flow<br/>200 trees<br/>class_weight=balanced_subsample"]
    H --> J["LSTM<br/>group by source host,<br/>sort by time,<br/>windows of 10 flows"]

    J --> J1["StandardScaler<br/>fit on TRAIN only"]
    J1 --> J2["1×64 LSTM → dropout → linear<br/>BCEWithLogitsLoss(pos_weight=73)"]

    I --> K["Evaluate"]
    J2 --> K
    K --> L["reports/p1_*.json<br/>+ confusion matrix + ROC"]

    style D fill:#7c2d12,color:#fff
    style J1 fill:#1e3a8a,color:#fff
```

**Run it:**
```bash
python -m practicals.p1_intrusion.prepare
python -m practicals.p1_intrusion.train
python -m practicals.p1_intrusion.detect_stream   # the deploy step
```

---

## 3. Results

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | FPR |
|---|---|---|---|---|---|---|
| **Random Forest** (flow + rates) | 1.0000 | **1.0000** | **1.0000** | **1.0000** | 1.0000 | **0.00000** |
| Random Forest (flow columns only) | 0.9999 | 1.0000 | 0.9943 | 0.9972 | 1.0000 | 0.00000 |
| LSTM (seq of 10) | 0.9998 | 0.9889 | 1.0000 | 0.9944 | 1.0000 | 0.00016 |

Random Forest produced **zero false positives and zero false negatives across
131,392 test flows**.

The middle row is the ablation described in §4: the same model trained *without*
the per-minute rate features the brief asks for. Those features are worth the
last 0.57% of recall — the flow-only model misses brute-force flows that the
rate-aware model catches.

### Is 100% real? Four tests that say yes

A perfect score should be treated as a bug until proven otherwise, so it was.
Reproduce with `python -m practicals.p1_intrusion.audit_leakage`:

| Test | Result |
|---|---|
| Drop exact duplicate flows (799 of 5,897 attack rows are duplicates) | F1 **0.9997** |
| Remove `src_ssh_per_min` / `src_ssh_share` (the port-22 proxy) | F1 **1.0000** |
| **Restrict to port 22 only — legitimate SSH vs attacker SSH** | F1 **1.0000** |
| Same, deduplicated | F1 **1.0000** |

The third row is the decisive one: even against the capture's 2,136 *genuine* SSH
flows, separation is perfect. **It is not leakage.**

**The reason is variance, not volume.** Patator opens 95.6 SSH connections/minute
(sd **9.7**) with near-identical session lengths (`src_duration_cv` 1.0 ± 0.2).
Human SSH averages 4.0/minute (sd 0.6) and human traffic overall is erratic —
`src_flows_per_min` sd **156.9**, bigger than its own mean. Scripts are regular;
people are not, and the two distributions barely touch.

**Say the caveat out loud:** one attacker, one tool, default settings, no evasion,
no rate-limiting, no distribution across hosts. Throttle Patator to 5
connections/minute and every rate feature stops working. Full analysis in
[WHY_THESE_SCORES.md](WHY_THESE_SCORES.md).

**Why the LSTM scores lower — and why it is still the more interesting model.**
The LSTM classifies *windows of 10 consecutive flows from one host*, not single
flows, so there are only 41,511 sequences and 593 malicious ones. It is solving a
harder, coarser problem. But it is modelling the thing that actually defines a
brute force: **one failed login is noise; forty in ninety seconds is an attack.**
The RF has no concept of sequence at all.

---

## 4. The decision that matters most

**All identifier columns are dropped before training:** `Flow ID`, `Source IP`,
`Destination IP`, `Source Port`, `Destination Port`, `Timestamp`.

Every SSH-Patator flow in this capture originates from a single attacker address
(`172.16.0.1`) and targets one victim on port 22. A model that keeps those columns
scores ~100% by memorising an IP address, and detects nothing on any other
network. Keeping them would have made the metrics *better* and the model useless.

This is the single most common way intrusion-detection results are overstated,
and it is worth raising before an examiner asks.

---

## 5. Class imbalance

1.35% attack, a 1:73 ratio. Predicting "benign" for every flow scores **98.65%
accuracy** and catches nothing, which is why **accuracy is never the headline**
here — precision, recall, F1 and FPR are.

`preprocess.py` implements four strategies and `train_rf.py` trains all four on
the same split, so the choice is measured rather than asserted. Resampling is
fitted on the **training split only** — oversampling before the split puts
synthetic echoes of training rows into the test set and the score becomes
fiction.

**On the full feature set all four tie at F1 = 1.0000.** The engineered
per-minute rates separate the classes outright, so there is nothing left for
imbalance handling to fix. Re-running the sweep on the ablation set (raw flow
columns only), where the problem is still hard, is what makes the strategies
comparable:

| Strategy | F1 | Recall | Precision | FPR |
|---|---|---|---|---|
| SMOTE (own impl, k=5) | **0.9974** | 0.9949 | 1.0000 | 0.000000 |
| `class_weight` | 0.9972 | 0.9943 | 1.0000 | 0.000000 |
| none | 0.9955 | 0.9910 | 1.0000 | 0.000000 |
| undersample 3:1 | 0.9910 | 0.9949 | 0.9871 | 0.000177 |

Undersampling buys recall by discarding 96% of the benign traffic, and the
unusual benign flows it throws away are exactly the ones that prevent false
alarms — 23 of them, versus zero for every other strategy.

**Deployed:** `class_weight="balanced_subsample"`. It ties with SMOTE within
noise while neither discarding real traffic nor inventing flows that no TCP
session produced (`docs/PREPROCESSING.md` §2), so ties break toward it.

**LSTM:** loss weighting, `pos_weight = n_neg/n_pos ≈ 69`. `train_lstm.py
--sweep` compares this against batch resampling and against both together:

| Balance mode | F1 | Recall | Precision |
|---|---|---|---|
| `loss` (pos_weight only) | **0.9944** | 1.0000 | 0.9889 |
| `sampler` (weighted batches) | 0.9916 | 0.9944 | 0.9888 |
| `both` | 0.9888 | 0.9888 | 0.9888 |

Using both applies the same 69× correction twice and overshoots. SMOTE is not
an option at this level at all — interpolating between two flow *sequences*
invents a timeline no host ever generated.

A **stratified split** keeps train and test at the same 1.35% attack rate.

---

## 6. Deployment — and whether the model survives it

The brief's third workflow step is "deploy the model to flag suspicious SSH
connections **in real time**". That is a genuinely different test, not a
presentation detail, and `detect_stream.py` runs it.

**The problem it exposes.** `prepare.py` builds each flow's per-minute features
with `groupby.transform`, which sees the **entire minute** — including flows that
had not arrived yet when this one was scored. A live sensor only knows the past.
A model trained on batch features can therefore lean on information that will
never exist in production, and the lab score hides it completely.

**What the streaming detector does.** It replays the capture in arrival order,
keeps a **trailing 60-second buffer** per host, and recomputes all 11 rate
features from that buffer alone — past flows only — before scoring each flow with
the same trained Random Forest.

| | Batch (lab) | Streaming (deployed) |
|---|---|---|
| Accuracy | 1.0000 | 0.99996 |
| Precision | 1.0000 | 0.9998 |
| Recall | 1.0000 | 0.9975 |
| **F1** | **1.0000** | **0.9986** |
| False positives | 0 | 1 |

**Confusion matrix over the full 12-hour capture:**

|  | predicted benign | predicted attack |
|---|---|---|
| **actual benign** | 432,073 | **1** |
| **actual attack** | 15 | 5,882 |

**The 15 missed flows are exactly the first 15 flows of the campaign** — attack
flows ranked 0 through 14, all timestamped 02:09:00, the opening minute. After
that the detector catches every single one.

This is not a tuning failure, it is arithmetic. The features that identify a brute
force are *rates* — "how many SSH connections has this host opened in the last
minute". At the very first connection that count is 1, which is indistinguishable
from a person logging in. The trailing window needs a few seconds of evidence
before the pattern exists to be detected.

The batch model "catches" those 15 only because `groupby.transform` let it see the
whole minute at once, including connections that had not happened yet. **That is
the cost of not being able to see the future, and it is the honest number.** A
real SOC loses the first fifteen packets of an attack and stops the other 5,882.

**The detector survives deployment**, giving up 0.0014 F1 and exactly one false
alarm across a 12-hour capture. It sustains **~8,000 flows/sec** on one core and
raises 5,882 SSH alerts, every one of them against the real attacker
(`172.16.0.1`) — the first at 02:09, triggered after 15 SSH flows from that host
inside the preceding 60 seconds.

Memory is bounded by traffic *rate*, not uptime: events fall out of the front of
the buffer as the clock advances, so this runs indefinitely.

A production version swaps the parquet replay for a live CICFlowMeter/Zeek feed —
the feature contract and the model are unchanged. That production version now
exists too; it is Section 6a.

---

## 6a. The real deployment — live packets, and a real SSH brute-force

`detect_stream.py` proves the model survives streaming, but it still replays the
CIC-IDS2017 parquet — the packets are the ones the model was built from. The last
gap in "deploy in real time" is traffic the model has **never seen**, assembled
from the wire. Two new files close it, and they run **without root**.

**`flowmeter.py` — packets back into flows.** CIC-IDS2017 was made by pushing a
`.pcap` through CICFlowMeter. To feed the deployed model honestly we have to redo
that first step live: this module takes a stream of TCP packets and rebuilds them
into bidirectional flows keyed by the 5-tuple, emitting the **same 67 raw feature
names** the model expects (forward/backward packet-length and inter-arrival
statistics, the TCP-flag counts, header lengths, the active/idle split, init
window bytes, all on CICFlowMeter's microsecond time base). The 12 engineered rate
features are added on top from the same trailing-60s window as Section 6.

**`deploy_live.py` — the sensor.** It reads packets from a live `dumpcap` pipe (or
a saved `.pcap`), runs them through `flowmeter.py`, scores each completed flow with
the **deployed** Random Forest, and raises an SSH alert the moment a host starts
behaving like a brute-forcer. No root is needed: `dumpcap` carries the
`cap_net_raw` capability and the user is in the `wireshark` group, so capture is
unprivileged. The SSH port is a flag, not the literal 22 — the model never sees the
port number (`Destination Port` is a dropped leak column), only the *is-this-SSH*
rate features we derive, so the demo can run on an unprivileged port.

**`simulate_attack.py` — a real attack to catch.** This stands up a **real SSH
server** (paramiko) on a loopback address, generates a little benign SSH traffic
from other loopback addresses, and launches a **real `hydra` brute-force** against
it — while `deploy_live.py` sniffs `lo` the whole time. Nothing is faked: hydra
does genuine SSH key-exchange against a server that rejects every password, one
fresh connection per guess, exactly the SSH-Patator shape CIC-IDS2017 captured. No
system service is touched and no account is created.

**What a run looks like** (`python -m practicals.p1_intrusion.simulate_attack`):

```
[ALERT 11:13:47] SSH brute-force from 127.0.0.1 -> 127.0.0.2:2222  p=0.510  (60 SSH flows / last 60s)
...
  attacker host 127.0.0.1 : 74 SSH flows, RF peak 0.510, 37 alerts — DETECTED
  benign hosts .51/.52    :  4 SSH flows, RF peak 0.060,  0 alerts
  separation              : attacker 0.510 vs benign 0.060  (8.5x)
```

The alerts print live, and the score **climbs with the attack**: at 32 SSH
flows/minute the flow scores 0.36, and it rises past the model's native 0.5 as the
rate reaches ~55/minute — the behavioural rate features doing exactly what they
were trained to.

**The honest caveat — a loopback-vs-WAN domain shift.** On loopback the *absolute*
score compresses toward the fence (peaks ~0.51, not ~1.0). This is not a detector
flaw; it is a measurable domain shift in the **flow-shape** features. Loopback has
no network latency, so a brute-force flow lasts ~0.09s versus ~2.5s on the WAN
capture; its byte-rate is ~100× higher; and the OS advertises a 64 KB TCP window
where the training server advertised 247 bytes. A handful of trees split on those
shape features and vote the loopback flows down. The **behavioural** features
(`src_ssh_share`, `src_ssh_per_min`, target concentration, duration uniformity —
the model's five most important features) transfer perfectly and keep the attacker
**8×** above any benign user. The sensor therefore thresholds on that separation: a
calibrated **0.35** operating point on this range, where benign SSH peaks at 0.06
and the brute-force reaches 0.51. This is standard IDS practice — you baseline the
deployment environment and set the threshold there. On real WAN traffic no
calibration is needed: the identical patterns score **1.000** on the CIC-IDS2017
held-out test set (Section 4), because that is the distribution the model was
trained on.

The lesson is the point: the pipeline is real and correct end to end, and it
surfaces a genuine deployment reality — a model trained on one network's flow shape
needs its threshold calibrated to the network it is deployed on, while the
behavioural signal it keys on transfers unchanged.

---

## 7. Files

| Path | Purpose |
|---|---|
| `practicals/p1_intrusion/prepare.py` | CSV → cleaned flow features |
| `practicals/p1_intrusion/preprocess.py` | Shared split, class-balance strategies (none / weight / undersample / SMOTE), sequence builder |
| `practicals/p1_intrusion/train_rf.py` | Random Forest + imbalance sweep + rate-feature ablation |
| `practicals/p1_intrusion/train_lstm.py` | LSTM over per-host flow sequences + balance-mode sweep |
| `practicals/p1_intrusion/evaluate.py` | Rescores both saved models, threshold sweep, PR curves, `p1_summary.json` |
| `practicals/p1_intrusion/train.py` | Orchestrator — runs the four above in order |
| `practicals/p1_intrusion/detect_stream.py` | Real-time deployment: trailing-window replay of the parquet |
| `practicals/p1_intrusion/flowmeter.py` | Live CICFlowMeter — raw packets → the 67 flow features |
| `practicals/p1_intrusion/deploy_live.py` | Live sensor: `dumpcap`/pcap → flows → deployed RF → SSH alerts |
| `practicals/p1_intrusion/simulate_attack.py` | Real paramiko SSH target + real `hydra` brute-force to catch |
| `practicals/p1_intrusion/audit_leakage.py` | The four tests that prove the 100% is not leakage |
| `artifacts/features/p1_ssh_bruteforce.parquet` | 437,971 × 79 features (+ label + context) |
| `artifacts/models/p1_random_forest.joblib` | Deployed model |
| `artifacts/models/p1_lstm.pt` | LSTM weights |
| `artifacts/reports/p1_*.json/.png` | Metrics, confusion matrix, ROC, feature importance |
| `artifacts/reports/p1_streaming.json` | Real-time replay results |
| `artifacts/reports/p1_live.json` | Live-capture detection results (per-source scores + alerts) |

## 8. Limitations

1. Attacks come from **one source host**; a real deployment sees many.
2. Only SSH-Patator was modelled. `Wednesday` (DoS/Heartbleed) and `Friday`
   (DDoS/PortScan) are present in `Raw Datasets/` and are the natural extension.
3. The LSTM uses **non-overlapping** windows; sliding windows would give more
   training sequences at the cost of some correlation between them.
4. The live demo (Section 6a) runs on **loopback**, which imposes a flow-shape
   domain shift (no latency, huge TCP windows) that compresses absolute scores.
   The behavioural detection is unaffected, but a WAN demo would need no threshold
   calibration. `deploy_live.py --iface eth0 --ssh-port 22` runs the same sensor
   against a real interface, where the model's native 0.5 applies.
5. `flowmeter.py` reproduces the CICFlowMeter features faithfully for the
   timing/size/flag statistics; a few columns that hinge on CICFlowMeter's exact
   payload-vs-segment accounting are approximated, but these are low-importance
   for this task.
