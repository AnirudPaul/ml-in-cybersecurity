---
layout: default
title: Memory & Running
---

# Running the project without running out of memory

This machine has **15 GB of RAM** and the datasets add up to about **20 GB**. So the
rule for the whole project is simple:

> Never load a whole dataset. Read it in pieces, shrink each piece to the numbers
> you actually need, and throw the piece away.

This page explains the crash that used to happen, what was changed, and how to run
things safely.

---

## 1. What used to go wrong

Running the malware feature extraction pushed memory to 100% and the run died —
sometimes taking the desktop with it.

The cause was one line:

```python
with ProcessPoolExecutor() as pool:      # <- no limit given
```

When you don't tell Python how many worker processes to start, it starts **one per
CPU core**. This machine has **24 cores**, so it started 24 workers.

Each worker was doing genuinely heavy work: decrypt a family archive, hold the APK
bytes in memory, and (in the deep pass) build an Androguard call graph of every
method in the app. One worker on its own can peak around **2.5 GB**.

```
24 workers  x  ~2.5 GB each  =  ~60 GB wanted
                                 15 GB available
```

The Linux out-of-memory killer then kills the process. Nothing was wrong with the
analysis — there was just far too much of it happening at the same time.

The trap here is that **core count tells you nothing about memory.** A machine with
many cores and modest RAM will happily start more work than it can hold.

---

## 2. The fix: `common/resources.py`

A small helper now decides how much runs at once. Three ideas, all plain:

### Count workers by memory, not by cores

```python
workers = worker_count(MB_PER_WORKER)
```

It reads `MemAvailable` from `/proc/meminfo` — the kernel's own honest estimate of
what a new process can get — keeps 35% back as headroom, and divides by how much
one worker costs. Each extractor declares its own cost, because they are not equal:

| Pass | Cost per worker | Why |
|---|---|---|
| `extract_static.py` | 700 MB | reads the manifest and scans dex bytes |
| `extract_dynamic.py` | 700 MB | same shape of work |
| `extract_deep.py` | 2500 MB | full disassembly + call-graph cross-references |

On this machine that works out to about **9 workers** for the light passes and
**3 workers** for the deep one, instead of 24 for all of them. It adapts: if you
have a browser open eating RAM, it starts fewer.

### Only queue a few jobs ahead

Submitting all 317 archives at once means 317 result payloads waiting in the parent
process. `bounded_map()` keeps roughly two jobs per worker in flight and pulls each
result out as it lands, so finished work can never pile up unread.

It also **skips a job that fails or hangs** instead of killing the run. Across a few
hundred malware archives, a couple of broken ones are expected.

### Recycle workers and cap threads

Workers are replaced after 8 archives, so any slow leak in the APK parser cannot
build up. And `cap_thread_pools()` stops every worker from starting its own NumPy
maths thread pool — otherwise 9 workers x 24 threads is hundreds of threads all
holding their own scratch buffers.

---

## 3. How the big files are read

### CERT `http.csv` — 14 GB

Read in chunks. Each chunk is counted up per user-day and then dropped:

```
read 400,000 rows -> count per user-day -> keep the small summary -> discard rows
```

Chunk size used to be 2,000,000 rows. That sounds fine until you remember the `url`
column is long free text, which made a single chunk several GB on its own. At
**400,000 rows** a chunk stays well under a gigabyte.

Partial summaries are added together every 8 chunks, so the memory used tracks the
number of **employees** (1,000 rows) rather than the size of the file. The totals
come out identical either way — adding up counts in batches gives the same answer
as adding them all at the end.

**Result: the 14 GB file is processed with a peak of about 2.1 GB.**

### Counting external email without a Python loop

The old code walked every recipient of every email in Python:

```python
recips.apply(lambda s: sum(1 for r in s.split(";") if r and "dtaa.com" not in r))
```

That builds millions of temporary lists and strings. The same answer comes from two
vectorised counts, because **every email address contains exactly one `@`**:

```python
n_external = recips.str.count("@") - recips.str.count("dtaa.com")
```

Recipients total, minus the internal ones, equals the outsiders. This was checked
against the old loop on 300,000 rows: **0 mismatches**.

### P1 flow features stored as float32

The CIC-IDS2017 table is converted column by column and stored as `float32` rather
than `float64`. The models cast to `float32` when they train anyway, so the extra
precision was never used — it just doubled the size of every intermediate copy.

---

## 4. Measured results

Each pipeline was re-run after the changes and produced **exactly the same feature
tables** as before:

| Stage | Peak memory | Output (unchanged) |
|---|---|---|
| P1 prepare | 1.16 GB | 437,971 flows x 84 columns |
| P1 train (RF + LSTM) | 2.37 GB | RF F1 1.0000, LSTM F1 0.9944 |
| P4 prepare (16 GB of logs) | 2.11 GB | 330,285 user-days, 986 malicious |
| P4 train | 1.16 GB | 23/25 insiders caught |
| P3 static + dynamic | 6.6 GB peak system (9 workers) | 620 APKs |
| P3 deep | 6.7 GB peak system (3 workers) | 616 APKs, ran to completion |

The machine has **15.7 GB**, so the heaviest pass now peaks at under half of it.
The deep pass had never once finished before this change — it was the thing
getting killed.

Nothing about the analysis changed. Only how much of it runs at once.

---

## 5. How to run things

```bash
pip install -r requirements.txt

python run_all.py                  # everything, start to finish
python run_all.py --skip-prepare   # retrain from cached features (fast)
python run_all.py p1 p4            # only some practicals
```

Per practical:

```bash
python -m practicals.p1_intrusion.prepare
python -m practicals.p1_intrusion.train

python -m practicals.p3_malware.prepare              # all three APK passes
python -m practicals.p3_malware.prepare --skip-deep  # the two fast passes only
python -m practicals.p3_malware.train                # RF + XGBoost
python -m practicals.p3_malware.train_deep           # CNN, LSTM, SVM, ensemble
```

### Practical advice

- **Feature extraction is the slow part.** Once `artifacts/features/` is populated,
  use `--skip-prepare` — you almost never need to rebuild features to retrain.
- **The deep APK pass is the heaviest job in the project.** Use `--skip-deep` if you
  only need `train.py`; the deep table is what `train_deep.py` additionally needs.
- **Close memory-hungry apps before a full run.** The worker count is decided from
  free memory *at the moment the pass starts*, so a browser eating 4 GB means fewer
  workers and a slower run.
- **If it still runs tight**, raise `MB_PER_WORKER` at the top of the extractor
  (fewer, bigger workers) or raise `HEADROOM` in `common/resources.py`.
- **Watch it live** in another terminal:

  ```bash
  watch -n 2 free -h
  ```

- `Raw Datasets/` is **read-only**. Nothing in this project writes to it.
