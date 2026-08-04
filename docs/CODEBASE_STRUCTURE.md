---
layout: default
title: Codebase Structure
---

# How this codebase is laid out

> A map of the whole repository — what every directory is for, the one pattern
> that repeats across all four practicals, and where to look when you want to
> change something. Read this once and the rest of the code stops looking like a
> pile of files.

---

## The one idea that explains everything

Every practical is the **same four-step pipeline**. Once you see it in P1, you
have seen it in all four:

```
prepare  ─►  preprocess  ─►  train  ─►  evaluate
  │             │              │           │
raw data    clean rows,     fit the     metrics,
→ features   split, scale   model(s)    plots, JSON
```

- **prepare** — read the raw dataset (gigabytes) and write one tidy feature
  table to `artifacts/features/`. Slow; you run it once.
- **preprocess** — split into train/test, handle class imbalance, scale.
- **train** — fit the model, save it to `artifacts/models/`.
- **evaluate** — score it, draw the confusion matrix and ROC curve, write a JSON
  summary to `artifacts/reports/`.

Each practical also has a `train.py` that is just an **orchestrator** — it calls
the steps above in order. So `python -m practicals.p1_intrusion.train` runs the
whole of P1, and `run_all.py` runs the whole of everything.

**Why the split into small files?** Early on each practical was one big
`train.py`. It grew to the point where you could not change the imbalance
strategy without rereading the model code. Splitting it means each file does one
thing and can be run and understood on its own.

---

## Top-level tour

```
ML in cyber/
├── run_all.py            ← the master switch: runs any/all practicals
├── README.md             ← project overview and results
├── requirements.txt      ← Python dependencies
├── DATA.md               ← where each dataset comes from (not included in repo)
│
├── common/               ← shared code every practical imports
├── practicals/           ← the four practicals, one folder each
├── dashboard/            ← Flask SOC dashboard that replays results
├── docs/                 ← this documentation (also the published website)
│
├── Raw Datasets/         ← 20 GB of source data + live malware  (NOT in git)
└── artifacts/            ← everything the code generates
    ├── features/         ← feature tables            (NOT in git — rebuilt)
    ├── models/           ← trained models            (NOT in git — rebuilt)
    ├── reports/          ← metrics, plots, JSON       (IN git — the results)
    ├── quarantine/       ← an unpacked APK mid-run    (NOT in git — malware)
    └── sandbox/          ← detonation traces + pcaps  (NOT in git — malware)
```

**What is and is not in the repo, and why it matters to you:**

| In git | Not in git |
|---|---|
| All code (`common/`, `practicals/`, `dashboard/`) | `Raw Datasets/` — the data, incl. live malware |
| All docs (`docs/`) | `artifacts/features/`, `artifacts/models/` — big, rebuildable |
| `artifacts/reports/` — the results, so they read without running | `artifacts/quarantine/`, `artifacts/sandbox/` — live samples |
| | `tools/` — Frida venv, JADX (300 MB of binaries) |

You **clone the code and the results**, then supply the data yourself and
rebuild the features. Nothing dangerous or huge travels through git. This is
enforced by `.gitignore` — do not fight it.

---

## `common/` — the shared foundation

Four files every practical leans on:

| File | What it does |
|---|---|
| `paths.py` | Every dataset and output path in one place. `Raw Datasets/` is treated as strictly read-only; everything generated goes under `artifacts/`. |
| `resources.py` | Sizes worker pools from **free RAM**, not core count. This is the fix for the out-of-memory crash — 24 workers each holding an APK call graph killed a 15 GB machine. Never open a `ProcessPoolExecutor` without it. |
| `apk_corpus.py` | Pulls samples out of the AES-encrypted year-repos. Handles the mess that only 444 of 648 samples actually end in `.apk` — the rest are bare hashes or nested zips. |
| `evaluate.py` | The shared `report()` helper. Every practical funnels results through it, so all four write-ups and the dashboard read an identical metrics schema. |

If you change how results are scored or where files live, it is almost certainly
a `common/` change, and it affects all four practicals at once.

---

## `practicals/` — the four practicals

```
practicals/
├── p1_intrusion/     Intrusion detection — SSH brute force   (Yash)
├── p2_anomaly/       DNS-exfiltration anomaly detection       (Liza)
├── p3_malware/       Malware classification + hybrid  ← YOU   (Shivom)
└── p4_insider/       Insider-threat detection                 (Anirud)
```

Every folder follows the same-four-step pattern. Here is P1, the simplest, as
the template:

```
p1_intrusion/
├── prepare.py        raw CIC-IDS2017 flows → clean SSH brute-force table
├── preprocess.py     split, scale, imbalance strategies
├── train_rf.py       Random Forest        (the two models…)
├── train_lstm.py     LSTM
├── evaluate.py       metrics + plots
├── train.py          orchestrator: runs all of the above
└── (extras)          detect_stream.py, deploy_live.py, flowmeter.py, …
                      the "real-time deployment" half — live traffic, real hydra
```

P2 and P4 are the same shape (`p2` has `train_iforest.py` + `train_ocsvm.py`;
`p4` has `train_logreg.py` + `train_rf.py` + `plots.py`).

---

## `practicals/p3_malware/` — your practical, in detail

P3 is the biggest, because the brief asks for three *kinds* of evidence about
each app, not one. So instead of a single `prepare.py`, it has **three
extractors**:

```
p3_malware/
│
│  ── FEATURE EXTRACTION (three views of each APK) ──
├── extract_static.py    manifest + dex API surface — what the app CAN do
├── extract_dynamic.py   recovered behavioural indicators — what it's WIRED to do
├── extract_deep.py      disassembled call graph + API sequence + byte-image
├── taxonomy.py          maps 315 malware families → 7 behavioural categories
├── prepare.py           runs the three extractors, writes the feature tables
│
│  ── MODELS ──
├── train.py             RF + XGBoost on static / dynamic / hybrid feature sets
├── train_deep.py        CNN (byte image), LSTM (API sequence), SVM, RF+LSTM
│
│  ── THE TWO CHALLENGES from the brief ──
├── online.py            zero-day: does retraining help as new families appear?
├── adversarial.py       evasion: attack the model, then harden it
│
├── catalogue.py         builds the numbered "what is every APK" catalogue
│
└── sandbox/             ← the live detonation sandbox (see below)
```

**The static / dynamic / hybrid split is the point of P3b.** `train.py` trains
the same model three times — on static features, on dynamic features, and on
both fused — so you can show fusion wins (0.6952 → 0.6098 → **0.7338**).

### `p3_malware/sandbox/` — running real malware safely

This is the part that actually executes samples. It is a small operating system
of its own:

```
sandbox/
├── avd.py            boots a throwaway Android emulator (QEMU/KVM) and
│                     applies iptables containment — the VM that keeps you safe
├── inetsim_lite.py   the fake internet: DNS sinkhole + TCP catch-all on the host
├── quarantine.py     the ONE place a sample is written to disk, deliberately
├── detonate.py       one sample, start to finish: boot → contain → hook → log
├── frida_trace.py    drives Frida to hook the running process
├── hooks.js          the Frida agent — what Java/libc calls to watch for
├── features.py       turns one run's logs into a feature row, compares to static
├── batch.py          ← runs SEVERAL samples and aggregates them (the master run)
└── deobfuscate.py    JADX-based obfuscation measurement (Part B demo)
```

Read `batch.py` and `detonate.py` first — the rest are the machinery they call.
The safety design (why the malware can't touch your laptop) is in
[P3_START_HERE_SOUMYA.md §3](P3_START_HERE_SOUMYA.md) and
[SANDBOX_METHODOLOGY.md](SANDBOX_METHODOLOGY.md).

---

## `dashboard/` — the SOC dashboard

A small Flask app that replays real records through the trained models, so the
results are something you can click through rather than a wall of JSON.

```
dashboard/
├── app.py                the Flask server
├── templates/index.html  the page
└── static/               app.js + style.css
```

Run it with `python dashboard/app.py` after the models are trained.

---

## `artifacts/reports/` — where results live

239 files, and the naming is systematic once you see it:

```
p3_summary.json                        ← headline numbers for P3
p3_static_random_forest_random.json    ← one model, one feature set, one CV scheme
p3_static_random_forest_random_confusion.png
p3_batch_summary.json                  ← the batch detonation result
```

The pattern is `p{N}_{featureset}_{model}_{scheme}.{json,png}`. The `*_summary.json`
files are the ones you quote; the rest are the per-model detail behind them.

---

## Reading order, if you are new

1. **This file** — you are here. The shape of things.
2. `run_all.py` — 60 lines, shows how the four practicals are wired together.
3. `practicals/p1_intrusion/` — the simplest practical, the template for the rest.
4. `practicals/p3_malware/train.py` — your actual models, the fusion result.
5. `practicals/p3_malware/sandbox/batch.py` — the live half.
6. [P3_START_HERE_SOUMYA.md](P3_START_HERE_SOUMYA.md) — how to actually run P3.

---

## The rules that are not obvious from the code

- **`Raw Datasets/` is read-only.** Nothing writes to it. Ever.
- **Everything generated goes under `artifacts/`.** Nothing generated goes
  anywhere else.
- **Never open a `ProcessPoolExecutor` without `common.resources.worker_count()`** —
  that is what stops the out-of-memory crash.
- **Never commit a sample.** `quarantine/`, `sandbox/`, `Raw Datasets/`, `tools/`
  are gitignored for a reason.
- **`artifacts/reports/` is committed on purpose** — so anyone can read the
  results without owning the data or running anything.

---

## Related documents

- [P3 Start here](P3_START_HERE_SOUMYA.md) — running P3, with the safety rules
- [Memory & running](MEMORY_AND_RUNNING.md) — the OOM fix, running on 15 GB
- [Preprocessing & class imbalance](PREPROCESSING.md) — the `preprocess.py` step, all four
- [Why these scores](WHY_THESE_SCORES.md) — the honest reading of every number
