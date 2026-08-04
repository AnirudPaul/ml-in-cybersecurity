---
layout: default
title: P3 — Start Here (Soumya)
---

# P3 — Start Here

> For picking up **Malware Classification (P3a)** and the **Hybrid Approach
> (P3b)** without having touched this repo before.
>
> Read sections 1–3 before you type anything. Section 3 is about live malware
> and is the only part of this document that can actually hurt you.

---

## 1. What you have been asked to do, in plain terms

Dr. Hemraj's brief has two halves, and they are really one question asked twice.

**P3a — Malware Classification.** Given an Android app, decide *what kind* of
malware it is: ransomware, spyware, banker, adware, dropper, SMS fraud, or
miner. Seven categories. You are told to do it two ways:

- **Static analysis** — read the app's code and manifest *without running it*.
  What permissions does it ask for? What API calls exist in the bytecode?
- **Dynamic analysis** — actually *run* it in a sandbox and watch. What files
  does it open? What domains does it contact? What system calls does it make?

**P3b — Hybrid Approach.** Do both, glue the two feature vectors together, and
show that the combination classifies better than either half alone.

That last sentence is the whole point of the practical. Everything below exists
to produce the evidence for it.

**The answer, so you know where you are heading:**

| What the model sees | Macro F1 |
|---|---|
| Static features only | 0.6952 |
| Dynamic features only | 0.6098 |
| **Both, fused** | **0.7338** |

Fusion wins. That is P3b's result, and it is already computed — your job is to
understand it, reproduce it, and be able to defend it.

---

## 2. What already exists (so you do not rebuild it)

Quite a lot. The repository already contains:

| Thing | Where | State |
|---|---|---|
| Static feature extraction | `practicals/p3_malware/extract_static.py` | done |
| Dynamic (recovered) features | `practicals/p3_malware/extract_dynamic.py` | done |
| Deep bytecode features | `practicals/p3_malware/extract_deep.py` | done |
| Models: RF, XGBoost, CNN, LSTM, SVM, RF+LSTM ensemble | `train.py`, `train_deep.py` | trained |
| Zero-day experiment | `online.py` | done |
| Evasion / adversarial experiment | `adversarial.py` | done |
| **Live Android sandbox** | `practicals/p3_malware/sandbox/` | working |
| Results | `artifacts/reports/p3_*.json` | present |

So you are not starting from zero. You are starting from "prove it works and
explain why."

**The one thing that is genuinely missing:** MobSF is named in the brief and is
not installed. Androguard does the same parse in code. If you are asked, say
that as a stated substitution — do not pretend it is there.

---

## 3. Safety — read this properly

`Raw Datasets/` contains **real, working Android malware**. Cerberus and Anubis
are banking trojans that steal credentials with fake login overlays. FinSpy and
Monokle are commercial surveillance implants. FluBot is an SMS worm that sends
real texts to real phone numbers.

These are not defanged teaching samples. They are the actual files.

### The rules

1. **Never run an APK on your own phone or laptop.** Not "just to see." The
   sandbox exists so you never have to.
2. **Everything runs inside a virtual machine.** The Android emulator is a QEMU
   guest with KVM. The malware executes in the guest; your Kali install is the
   host and is never the thing being infected. Verify it if you want:
   ```bash
   ps aux | grep qemu-system-x86_64
   ```
   You should see `-wipe-data -no-snapshot-save` — a fresh disk every boot,
   nothing saved back.
3. **The guest has no real internet.** Before any sample is installed,
   `avd.contain()` redirects all DNS to a fake local server and all TCP to a
   local catch-all, then `REJECT`s everything else on IPv4 *and* IPv6.
   `detonate.py` calls `verify_containment()` and **refuses to install** if that
   check fails. This is why the malware phones home to `10.0.2.2` (your own
   machine's fake server) instead of to its real command-and-control server.
4. **Samples on disk are deliberately awkward.** Extracted APKs land in
   `artifacts/quarantine/` as `.apk.quarantined`, mode `0600`, no execute bit,
   gitignored. They are deleted after every run. If a run crashes, clean up:
   ```bash
   python -m practicals.p3_malware.sandbox.quarantine --clean
   ```
5. **Never commit a sample.** `artifacts/quarantine/`, `artifacts/sandbox/` and
   `tools/` are all in `.gitignore`. Keep it that way.
6. **Do not do this on university wifi without saying so.** Containment means no
   packet reaches real attacker infrastructure — but if you ever disable it, a
   detonated banker will try to contact live C2 from the campus IP range.

If something goes wrong, the correct response is: kill the emulator, clean
quarantine, and ask. Nothing here is urgent enough to improvise with.

```bash
python -m practicals.p3_malware.sandbox.avd kill
python -m practicals.p3_malware.sandbox.quarantine --clean
```

The emulator boots with `-wipe-data`, so killing it discards the guest disk and
anything the sample did to it.

---

## 4. Set up and check

You need: Python environment, the Android SDK, KVM, and the Frida virtualenv.
On Anirud's machine these are already installed. Check with:

```bash
cd "~/Documents/ML in cyber"

ls -l /dev/kvm                              # hardware virtualisation
ls ~/Android/sdk                            # emulator + platform-tools
ls ~/.config/.android/avd                   # the csd6011-sandbox AVD
tools/frida-venv/bin/python -c "import frida; print(frida.__version__)"
```

Expected: a character device, an SDK tree, `csd6011-sandbox.avd`, and Frida
**16.7.x**. If Frida prints 17.x, stop — version 17 removed the Java bridge the
hooks depend on, and it must match the `frida-server` binary in `tools/`.

Full install instructions, if you are on a different machine: **Step 0** of
[P3_LIVE_DEMO.md](P3_LIVE_DEMO.md).

---

## 5. Path A — the machine learning, no malware executed

This is the safe half. Nothing is run; the APKs are parsed in memory. Start
here, because it is where the marks are.

```bash
# Retrain every P3 model from cached features (~4 minutes, no APK is executed)
python run_all.py p3 --skip-prepare
```

That runs four steps in order:

| Step | Module | What it produces |
|---|---|---|
| 1 | `p3_malware.train` | RF + XGBoost on static / dynamic / hybrid feature sets |
| 2 | `p3_malware.train_deep` | CNN (byte image), LSTM (API sequence), SVM, RF+LSTM ensemble |
| 3 | `p3_malware.online` | The zero-day experiment — does retraining help as new families appear? |
| 4 | `p3_malware.adversarial` | The evasion experiment — attack the model, then harden it |

Drop `--skip-prepare` only if the feature tables in `artifacts/features/` are
missing. Rebuilding them re-parses every APK and takes far longer.

**Where the answers land:** `artifacts/reports/`. The two files to open first
are `p3_summary.json` (the fusion comparison) and `p3_deep_summary.json` (CNN /
LSTM / SVM / ensemble).

---

## 6. Path B — the live sandbox, malware actually running

This is the half that makes the practical convincing, and the half that needs
section 3 respected.

### One sample, watched

Do this first, once, so you have seen what a run looks like:

```bash
python -m practicals.p3_malware.sandbox.detonate --sha 477b37aa --seconds 60
```

`477b37aa` is Cerberus, a banking trojan, package `com.radiofun.app`. Roughly
three minutes. You will see, in order: the fake internet start, the emulator
boot on a wiped disk, containment applied and then *verified*, frida-server
pushed, the APK installed, and then a live stream of API calls and network
connections. Watch for `androidradio.life` — that is its real C2 domain, being
resolved to `10.0.2.2`, which is the sinkhole on your own machine. That line is
containment working.

Then turn one run's logs into a feature vector and compare it to what the static
pass predicted:

```bash
python -m practicals.p3_malware.sandbox.features --sample 477b37aa --compare
```

### Many samples — the master script

This is the one you asked for. It picks samples, detonates each in a fresh
emulator, vectorises the logs, and aggregates everything into one table:

```bash
# five samples, one per category, ~20 minutes
python -m practicals.p3_malware.sandbox.batch --count 5

# more samples, longer trace window
python -m practicals.p3_malware.sandbox.batch --count 8 --seconds 90

# specific samples you have chosen yourself
python -m practicals.p3_malware.sandbox.batch --sha 477b37aa,c4f491f9

# only bankers
python -m practicals.p3_malware.sandbox.batch --count 4 --category banker

# no emulator window, e.g. over SSH
python -m practicals.p3_malware.sandbox.batch --count 5 --headless
```

**Budget ~2.5 minutes per sample**, more if one misbehaves. Most of that is
booting a clean emulator, and that cost is deliberate: each sample gets a fresh
wiped disk so sample 2 cannot inherit anything sample 1 installed or scheduled.
A verified `--count 5` run took **12.2 minutes**.

**Two things `batch.py` does for you that matter:**

- **It only picks samples that can install.** The emulator is x86_64, and 187 of
  the 648 samples ship ARM-only native libraries — those die at `adb install`
  with `INSTALL_FAILED_NO_MATCHING_ABIS`. It filters on `has_native == 0`, so
  you never hit that. (This is why FinSpy `ff8aaf49` is great for static demos
  and cannot be detonated.)
- **It picks one per category and prefers noisy samples.** Ranked by C2 hints
  and URL count, then spread across categories — because five bankers all doing
  the same thing is one data point, not five.

A sample that fails is recorded and stepped over, not fatal. "4 of 5 worked" is
in the summary; a batch never silently drops a sample.

### What it writes

| File | Contents |
|---|---|
| `artifacts/reports/p3_batch_observed.csv` | One row per sample — the raw observed feature vectors |
| `artifacts/reports/p3_batch_agreement.csv` | One row per behaviour — static vs observed, tallied |
| `artifacts/reports/p3_batch_summary.json` | The headline numbers |
| `artifacts/sandbox/<sample>/` | Per run: `frida.jsonl`, `net.jsonl`, `logcat.txt`, `run.pcap`, `features.json` |

### What a good run looks like

This is a real `--count 5` run, so you know what to expect:

```
detonated 4/5 samples in 12.2 min
failed: aba17776b98b8660

       sample_id                     package  obs_n_events  obs_n_unique_domains
477b37aa15058e1a            com.radiofun.app           606                    15
c4f491f9bb3a58e4            com.bitco.mining          1483                    12
fbb334a8dedbc84e com.yongdegree.face.feature           601                    19
a2fba41933c2043c        com.free350paytm.app           112                     4

agreement 21/32 (65.6%) · dormant 11 · missed statically 0
```

**Four of five is a normal outcome, not a broken run.** The fifth hung on
`adb install` and hit a 5-minute timeout; it is named in `failed_samples` in the
summary JSON. Re-run just that one later with `--sha aba17776` if you want it.

The number to quote is the last one: **missed statically = 0**. Across 32
behaviour checks on four different malware families, the sandbox never observed
a behaviour that static analysis had not already predicted. That is the evidence
that the static recovery shortcut is sound.

Open the packet capture in Wireshark — that satisfies the brief's Wireshark
requirement directly:

```bash
wireshark artifacts/sandbox/477b*/run.pcap
```

---

## 7. How to read the comparison (this is the important bit)

The batch prints a table with three verdicts. Understanding the difference is
most of the intellectual content of P3.

| Verdict | Means | Is it bad? |
|---|---|---|
| **agree** | Static predicted the behaviour, the sandbox saw it | No — this is the good case |
| **not triggered in window** | Static predicted a capability, the app did not use it in 60 s | **No.** Trigger-based malware sits still until its trigger fires. The capability is still in the bytecode |
| **RUNTIME ONLY — missed statically** | The sandbox saw something static never predicted | **Yes.** This is the one that would undermine the whole approach |

Say this clearly if asked, because it is the obvious trap question:

> A `static 1 / observed 0` cell is **not** a static false positive. A banking
> trojan waiting for you to open your banking app will do nothing for sixty
> seconds. The number that would actually damage our claim is the reverse
> direction, and on the Cerberus run that count is **zero**.

**Why this comparison exists at all.** The 602-row table the models train on is
built by *static recovery* of behaviour — reading what an app is wired to do —
not by detonating 602 samples. At ~4 minutes each that would be roughly 30 hours
of babysitting. The sandbox runs a handful of samples to **check that the
shortcut is sound**. It validates the method; it does not replace it. Be precise
about this. Claiming all 602 rows came from a sandbox is the one statement that
would be false.

---

## 8. Suggested order for your first day

1. Read section 3 again.
2. `python run_all.py p3 --skip-prepare` — see the models train, nothing runs.
3. Open `artifacts/reports/p3_summary.json`, find static / dynamic / hybrid F1,
   confirm fusion wins.
4. `detonate.py --sha 477b37aa` — watch one sample run once.
5. `features.py --sample 477b37aa --compare` — see the comparison for that one.
6. `batch.py --count 5` — get the aggregate over five.
7. Open `run.pcap` in Wireshark.
8. Read [P3_MALWARE_SHIVOM.md](P3_MALWARE_SHIVOM.md) for the results write-up
   and [SANDBOX_METHODOLOGY.md](SANDBOX_METHODOLOGY.md) for what was and was not
   done dynamically.

---

## 9. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `INSTALL_FAILED_NO_MATCHING_ABIS` | ARM-only sample on an x86_64 emulator | Pick a `has_native == 0` sample — `batch.py` does this automatically |
| Frida hangs forever at `spawn()`, no error | SELinux is enforcing, or containment broke loopback | Both are already fixed in `avd.py`; if you changed those rules, revert |
| `Java.perform is not a function` | Frida 17 — the Java bridge was removed | Use `tools/frida-venv` (pinned to 16.7.19) and a matching `frida-server` |
| Emulator will not boot | `ANDROID_AVD_HOME` not set, or no KVM | `avd.py` sets it; check `ls -l /dev/kvm` |
| Emulator boots but `adb root` refused | You are on a `google_apis_playstore` image | Must be plain `google_apis` — Play images never grant root |
| Trace is empty, 0 events | Sample is dormant, waiting on a trigger | Longer `--seconds`, or pick a sample with more C2 hints |
| `adb install ... timed out after 300 seconds` | Some samples wedge the package installer | Expected occasionally. `batch.py` records it in `failed_samples` and continues; retry that one alone with `--sha` |
| An APK is left in `artifacts/quarantine/` | A run crashed before cleanup | `quarantine.py --clean` |

---

## 10. Small glossary

- **APK** — an Android app package. A zip containing compiled bytecode (`.dex`),
  a manifest, and resources.
- **Manifest** — `AndroidManifest.xml`. Declares permissions and the events the
  app wants to wake up for. Readable without running anything.
- **Static analysis** — inspecting the file without executing it.
- **Dynamic analysis** — executing it and observing behaviour.
- **Frida** — an instrumentation tool that injects into a running process and
  reports function calls as they happen.
- **Sandbox / detonation** — running malware deliberately in a contained
  throwaway environment.
- **C2 (command-and-control)** — the attacker's server that malware reports to.
- **Sinkhole** — a fake server that answers instead of the real C2, so you can
  see what would have been sent without anything actually being sent.
- **Macro F1** — the F1 score averaged equally over all seven categories, so a
  rare class like `miner` counts as much as a common one like `spyware`. It is
  the honest metric here because the categories are very unbalanced.

---

## Related documents

- [P3 — Malware Classification + Hybrid](P3_MALWARE_SHIVOM.md) — the results
- [P3 Live demo runbook](P3_LIVE_DEMO.md) — full command sheet, install steps
- [P3 One-sample viva runbook](P3_VIVA_RUNBOOK.md) — the ~6 minute demo flow
- [P3 Sample deep dive: Cerberus](P3_SAMPLE_CERBERUS.md) — one sample in detail
- [Sandbox methodology](SANDBOX_METHODOLOGY.md) — what was and was not run
- [Why these scores](WHY_THESE_SCORES.md) — read before quoting any number
