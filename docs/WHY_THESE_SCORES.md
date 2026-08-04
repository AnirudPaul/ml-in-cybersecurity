---
layout: default
title: Why These Scores
---

# Why the scores are what they are

One practical scores **100%**. Another scores **59%**. A third reports **99.7%
accuracy** that is worth nothing at all, because doing nothing scores the same.
None of that is an accident, and none of it should be quoted without the reason
attached — a number you cannot explain is a number an examiner will take apart.

The rule this page follows: **always compare a score to what you get for free.**

| Practical | Model accuracy | Predict-the-majority baseline | Verdict |
|---|---|---|---|
| P1 intrusion | **1.0000** | 0.9865 | real, but a very easy problem |
| P2 anomaly (windowed) | **0.9822** | 0.5000 (balanced test set) | real and hard-won |
| P2 anomaly (per-query) | 0.5075 | 0.5000 | **the data has no signal at this unit** |
| P3 malware (grouped CV) | **0.5897** | 0.3140 | genuinely difficult, honestly reported |
| P4 insider | 0.9970 | **0.9970** | **identical to the baseline — read per-user recall instead** |

---

## P1 — why 100% is real, and why it is not impressive

A perfect score should be treated as a bug until proven otherwise. So it was
tested as one. Four ways.

### The tests

**1. Is the label leaking through an identifier?**
`Flow ID`, `Source IP`, `Destination IP`, `Source Port`, `Destination Port` and
`Timestamp` are all dropped before training (§4 of
[P1_INTRUSION_YASH.md](P1_INTRUSION_YASH.md)). Without that, the model memorises
`172.16.0.1` and scores ~100% while learning nothing.

**2. Is it memorising duplicate rows?**
CIC-IDS2017 contains exact duplicate flows — 7,677 of them, including **799 of the
5,897 attack flows (13.6%)**. On a random split a duplicate can sit in train *and*
test. Dropping every duplicate and re-running:

> deduplicated → **F1 0.9997**, one single false positive.

So duplication was not holding the score up.

**3. Is `src_ssh_per_min` smuggling `Destination Port` back in?**
It is derived from the port, so it is a fair suspicion. Removing `src_ssh_per_min`
and `src_ssh_share` entirely:

> without the SSH-derived features → **F1 1.0000**, unchanged.

**4. The decisive test — hard negatives.**
Comparing SSH-brute-force flows against *all other traffic* is easy; the real
question is whether the model can tell an attacker's SSH from a **legitimate**
SSH session. The capture contains 2,136 benign port-22 flows, so the task can be
restricted to port 22 only — real SSH vs attacker SSH, nothing else:

| Task | Accuracy | F1 |
|---|---|---|
| port 22 only, all features | 1.0000 | 1.0000 |
| port 22 only, no `src_ssh_*` features | 1.0000 | 1.0000 |
| port 22 only, deduplicated | 1.0000 | 1.0000 |

**It still separates perfectly.** The 100% is not leakage.

### So why *is* it perfect?

Because the attacker is a **script**, and scripts do not behave like people. The
giveaway is not the average, it is the **variance**:

| Feature | Benign SSH | Attacker SSH |
|---|---|---|
| `src_ssh_per_min` | 4.0 ± 0.6 | **95.6 ± 9.7** |
| `src_flows_per_min` | 65.8 ± **156.9** | 96.6 ± **10.2** |
| `dst_flows_per_min` | 27.9 ± 35.0 | 109.1 ± 12.1 |
| `src_duration_cv` | 2.0 ± 0.9 | **1.0 ± 0.2** |

Patator opens ~96 SSH connections a minute, every minute, with a standard
deviation of 10 — and every session is nearly the same length (`src_duration_cv`
1.0 ± 0.2). Human SSH use averages 4 connections a minute and is wildly erratic
(flow rate sd **157**, larger than its own mean).

**Machine-regularity is the signal.** The two distributions barely touch, so any
competent classifier will separate them. The Random Forest is not clever here; the
problem is easy.

### The honest caveat — say this before an examiner asks

100% describes **this capture**, not SSH brute force in general:

- **One attacker, one tool, one target.** A single Patator instance at default
  settings against one victim.
- **No evasion whatsoever.** An attacker throttling to 5 connections a minute
  lands *inside* the benign distribution, and every rate feature stops working.
- **Distributed brute force is invisible to this.** Split the same guesses across
  200 hosts and no single source looks unusual.
- **The streaming detector already shows the first crack.** With past-only
  features it misses the first 15 flows of the campaign, because at connection #1
  the rate is 1 — indistinguishable from a person. See
  [P1_INTRUSION_YASH.md](P1_INTRUSION_YASH.md) §6.

> **The defensible claim:** "the model perfectly separates default-configuration
> Patator from normal traffic in this capture, because scripted brute force has a
> machine-regular rate signature that humans do not — and we verified that by
> testing it against legitimate SSH alone." Not "our IDS is 100% accurate."

---

## P2 — why the same data scores 0.97 and 0.51

Both numbers come from the same DNS traffic. Only the **unit of analysis** changes.

**Per query (0.5067 — coin-flip).** A test set balanced 50/50 means chance is
50%, and the per-query model achieves 50.7%. It has learned essentially nothing,
and that is a property of the data, not the model: a **supervised** Random Forest
with full label access reaches only AUC 0.80 on the same features. A single DNS
lookup is genuinely weak evidence — CDN, cloud-storage and telemetry hostnames are
also long, random-looking and high-entropy.

**Per 50-query window (0.9822).** Exfiltration is only visible in aggregate:
*sustained* runs of long, numeric-heavy subdomains at an elevated query rate, all
pointed at a handful of domains. Windowing raised F1 from 0.12 to 0.9867.

That contrast **is** the experimental result, which is why the failing views are
kept in the report rather than deleted.

Also note this is **one-class learning** — the detectors never see an attack during
training, only benign traffic. Scoring 0.97 against attacks it has never been shown
is a meaningfully harder achievement than a supervised 0.97 would be.

---

## P3 — why 59% is the honest number, and why it is low

Seven malware categories, so **chance is 14.3%** and always guessing `spyware`
gets **31.4%**. The model reaches **58.97%** accuracy / 0.4573 macro-F1 under
family-held-out CV. That is roughly **4× chance** on a genuinely hard problem.

Why it is not higher:

1. **The grouped CV is deliberately brutal.** `StratifiedGroupKFold` holds out
   *whole families*, so the model classifies malware whose family it has never
   seen. The random-CV score is 0.7338 — the 0.28 gap between them is pure family
   leakage, and quoting the random number is the single most common way
   malware-classification results get overstated.
2. **602 samples across 7 classes**, with `miner` at 8 and `ransomware` at 14.
   Macro-F1 weights those tiny classes equally with `spyware` (190), so a handful
   of errors there moves the score a lot.
3. **The labels are weak.** Categories are derived from family *names* via
   `taxonomy.py`, not from vendor ground truth. Some of the "errors" are
   disagreements about labelling, not about the malware.
4. **Categories genuinely overlap.** A banking trojan that shows ads and drops a
   second payload is honestly three categories at once.

**A low number here is the correct number.** It would be trivial to report 0.73 by
quoting random CV — and it would be misleading.

---

## P4 — why 99.7% accuracy is worth exactly nothing

This is the most important row in the table, and the one to raise before an
examiner does.

> **Predicting "nobody is ever an insider" scores 99.70% accuracy.**
> **The model scores 99.70% accuracy.**
>
> They match to four decimal places, and one of them catches 23 insiders while
> the other catches zero.

That is exactly why accuracy is reported but never quoted as the headline. At a
0.30% base rate accuracy measures almost nothing except the class balance.

What the model actually does, from the confusion matrix:

|  | predicted normal | predicted insider |
|---|---|---|
| **actual normal** | 98,173 | 260 |
| **actual insider** | **39** | 257 |

It trades 260 false alarms — about **three alerts a day** across five months —
for catching **257 of 296** malicious user-days. The "always benign" baseline
scores 99.70% and catches **zero**.

**And this is the sharpest version of the point:** our model *also* scores
**0.9970 accuracy**. The two are identical to four decimal places. One catches 23
insiders; the other catches none. `evaluate.py` therefore scores the do-nothing
baseline as a **third model in the comparison table**.

The numbers to quote instead:

- **ROC-AUC 0.9800** — ranking quality, immune to the base rate.
- **23 of 25 insiders (92%) flagged at least once** — you need to catch the
  *person*, not every day of their campaign.
- **The alert-budget curve** — 3 alerts/day catches 23 of 25 insiders, and
  **42 alerts/day catches the same 23**. That is a staffing decision, not a
  metric.

The F1 of 0.6322 is held down by the same structural fact: precision is capped by
arithmetic at this base rate. With 296 positives among 98,729 user-days, even a
0.26% false-positive rate produces roughly as many false alarms as true ones.

---

## The one-line version for each

| Practical | Why the score is what it is |
|---|---|
| **P1 = 1.0000** | Scripted brute force is machine-regular (96 conn/min, sd 10) and humans are not (sd 157). Verified not to be leakage by testing against legitimate SSH alone. Easy problem, one attacker, no evasion. |
| **P2 = 0.9733** | Only after windowing. A single DNS query carries almost no signal (0.507 = chance); 50 consecutive queries carry a lot. |
| **P3 = 0.5897** | 7 classes, 602 samples, whole families held out, weak name-derived labels. 4× chance on a hard problem, honestly measured. |
| **P4 = 0.9970** | Meaningless — the do-nothing baseline scores *the same 0.9970* and catches nobody. Judge it on AUC 0.980, 92% of insiders caught, and the alert-budget curve. |
