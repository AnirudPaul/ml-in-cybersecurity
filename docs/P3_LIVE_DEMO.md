---
layout: default
title: P3a + P3b — Live Demo Runbook
---

# P3a + P3b — Live Demo Runbook

> Every command needed to run the **Malware Classification** and **Hybrid
> Approach** practicals in front of Dr. Hemraj, in the order the brief lists
> them, on a real Android sandbox.
> Companion to [P3 — Malware Classification + Hybrid](P3_MALWARE_SHIVOM.md),
> which explains the *results*. This page explains the *performance*.

---

## What we are demonstrating, and what we are substituting

The brief names six tools. Three of them do not survive contact with 2026, so
each one is mapped onto a working equivalent that plays the same role. Say this
out loud at the start — a stated substitution is a design decision, an unstated
one is a gap.

| Brief says | We run | Why |
|---|---|---|
| **Androguard** | Androguard 4.1.4 | Unchanged. Does all static parsing. |
| **CuckooDroid** | Android SDK emulator + `iptables` containment (`sandbox/avd.py`) | CuckooDroid is Python 2 and unmaintained since 2017. It booted a throwaway Android, cut its network and collected a log; we do those three things directly. |
| **Frida** | Frida 16.x, `sandbox/hooks.js` | Unchanged. Hooks Java APIs before the process is resumed. |
| **strace** | the libc layer of the same Frida agent | Once you are already inside the process, a separate `strace` binary adds nothing — and Frida hands us the syscall *arguments* as readable strings, which `strace` on a `google_apis` image will not. |
| **Wireshark** | emulator `-tcpdump` → real `.pcap` → open in Wireshark | Unchanged, just captured guest-side. |
| **JADX / MobSF** | JADX 1.5.6 | Used for the obfuscation demo in Part B. MobSF is a report GUI over the same Androguard parse we already do in code. |

**The one honest caveat**, and it is the question sir is most likely to ask:
the 602-sample feature table that the models are trained on is built by *static
recovery* of behaviour, not by detonating 602 samples. This demo detonates **one
or two** samples live, and then shows the observed behaviour lined up against
what the static pass predicted for that same sample. That comparison is the
evidence that the shortcut is sound. It is not a claim that every row came from
a sandbox.

---

## Step 0 — Tools (one-off, ~25 minutes, mostly downloading)

Already installed in this repo — nothing to do if you are on Anirud's machine:

```bash
tools/jadx/bin/jadx --version          # 1.5.6
tools/frida-venv/bin/frida --version   # 16.x
tools/frida-server                     # android-x86_64, same version as above
```

To reproduce on another machine:

```bash
# 1. JADX — portable, needs only a JRE, no root
mkdir -p tools && cd tools
curl -sL -o jadx.zip https://github.com/skylot/jadx/releases/download/v1.5.6/jadx-1.5.6.zip
unzip -q jadx.zip -d jadx && rm jadx.zip && chmod +x jadx/bin/*

# 2. Frida — in its own venv, because the Python package version and the
#    frida-server version inside the emulator must match exactly
python -m venv tools/frida-venv
tools/frida-venv/bin/pip install "frida-tools==13.7.1"
FRIDA_VER=$(tools/frida-venv/bin/python -c "import frida;print(frida.__version__)")
curl -sL "https://github.com/frida/frida/releases/download/${FRIDA_VER}/frida-server-${FRIDA_VER}-android-x86_64.xz" \
  | unxz > tools/frida-server && chmod +x tools/frida-server

# 3. Android SDK — emulator, platform-tools, and an Android 9 x86_64 image.
#    google_apis, NOT google_apis_playstore: only the former allows `adb root`,
#    which is what lets us install the containment rules.
export ANDROID_SDK_ROOT="$HOME/Android/sdk"
"$ANDROID_SDK_ROOT/cmdline-tools/latest/bin/sdkmanager" \
    "platform-tools" "platforms;android-28" \
    "system-images;android-28;google_apis;x86_64"

# 4. Wireshark for reading the pcap (tshark is usually already on Kali)
sudo apt install -y wireshark-qt
```

Requirements: a working `/dev/kvm` (check with `test -w /dev/kvm && echo ok`),
~10 GB free disk, and a JRE for JADX.

Create the sandbox VM once:

```bash
python -m practicals.p3_malware.sandbox.avd create
```

> **Nothing here needs `sudo` except Wireshark.** The SDK, JADX and Frida all
> install into the user's home directory, and the sinkhole listens on ports
> 5353/8080 so it never needs privileged binding.

---

## The containment story — rehearse this, sir will ask

Before you detonate anything in a room full of people, be able to explain in
thirty seconds why it is safe. Four layers, strongest first:

```mermaid
flowchart LR
    subgraph GUEST["Android 9 emulator — wiped every run"]
        M["malware sample"]
    end
    subgraph HOST["Kali host"]
        D["DNS sinkhole<br/>udp/5353"]
        C["TCP catch-all<br/>tcp/8080"]
        P["run.pcap"]
    end
    NET(["the real internet"])

    M -- "udp/53 → DNAT" --> D
    M -- "any TCP → DNAT" --> C
    M -. "everything else<br/>REJECTed v4 + v6" .-x NET
    GUEST -- "emulator -tcpdump" --> P
```

1. **Every outbound packet is redirected to a fake internet on the host.** DNS
   goes to a sinkhole that answers *every* question with `10.0.2.2`; all TCP
   goes to a catch-all that accepts the connection, logs the first 200 bytes and
   replies `HTTP/1.1 200 OK`. The sample believes it is online. Nothing routable
   leaves the guest.
2. **Anything that dodges the redirect is rejected**, IPv4 and IPv6, by a
   blanket filter rule.
3. **The disk is destroyed after every run** — `-wipe-data` plus
   `-no-snapshot-save`.
4. **The host never executes the sample.** It is only ever `adb install`-ed into
   the guest. The bulk feature extraction that produced the 602-row table never
   ran a sample at all.

The residual risk is a QEMU escape. That is real, rare, expensive, and not
something commodity Android crimeware carries. Say so plainly rather than
claiming the setup is perfectly safe.

`detonate.py` **refuses to install the sample** if the containment check fails,
so a mis-typed rule aborts the run instead of quietly exposing you.

---

# Part A — P3a: Malware Classification

Sir's four workflow steps, in order.

## A1 · Static analysis — code and manifest, without executing

Pick a sample worth detonating. This lists what the corpus has, most
network-active first:

```bash
python -m practicals.p3_malware.sandbox.quarantine --list spyware
```

Pull one out of the AES archive into quarantine (mode `600`, no execute bit,
gitignored, extension `.apk.quarantined` so a stray double-click does nothing):

```bash
python -m practicals.p3_malware.sandbox.quarantine --sha <first-8-of-id>
```

**Suggested sample for detonation: `477b37aa`** — Cerberus, a banking trojan,
package `com.radiofun.app` (it poses as a radio app). 3 known-C2 hosts, 17
embedded URLs, autostarts without user interaction and abuses the accessibility
service — plenty to observe in a 60-second window. Extraction takes under a
second: the family name in the feature table tells us which archive to decrypt,
instead of scanning all 317.

> ### Do not pick a detonation sample at random
>
> **The emulator is x86_64 and most Android malware ships ARM-only native
> libraries.** Those samples cannot be installed at all:
>
> ```
> INSTALL_FAILED_NO_MATCHING_ABIS: Failed to extract native libraries, res=-113
> ```
>
> **187 of the 648 samples fail this way, including FinSpy `ff8aaf49`** — which
> is still the right sample for the *static* and *obfuscation* parts, just not
> for detonation. The 461 pure-dex samples install fine. Pick one with:
>
> ```bash
> python - <<'PY'
> import pandas as pd
> from common.paths import FEATURES
> s = pd.read_parquet(FEATURES / "p3_static.parquet")
> d = pd.read_parquet(FEATURES / "p3_dynamic.parquet")
> m = s.merge(d, on="sha256", suffixes=("_s", ""))
> pure = m[m["has_native"] == 0].sort_values(["n_c2_hints", "n_urls"], ascending=False)
> print(pure[["sha256", "family", "category", "n_c2_hints", "n_urls"]].head(10).to_string(index=False))
> PY
> ```
>
> This is a real constraint of the analysis platform, not a flaw in the sample —
> say so if asked. Running ARM malware would mean a full-emulation arm64 AVD with
> no KVM, which is roughly an order of magnitude slower to boot and trace.

**Show the manifest.** This is the "analyze the app's code and manifest without
execution" line of the brief, and it takes two seconds:

```bash
tools/jadx/bin/jadx --version
python - <<'PY'
from androguard.core.apk import APK
from loguru import logger; logger.remove()
apk = APK("artifacts/quarantine/<id>.apk.quarantined")
print("package :", apk.get_package())
print("perms   :", len(apk.get_permissions()))
for p in sorted(apk.get_permissions())[:15]:
    print("   ", p.split(".")[-1])
print("receivers:", apk.get_receivers())
PY
```

**What to point at:** `RECEIVE_SMS`, `SYSTEM_ALERT_WINDOW`, `BIND_DEVICE_ADMIN`,
and a receiver registered for `BOOT_COMPLETED`. That last one is the single
strongest tell in the whole static feature set — an app that starts itself
before the user ever taps it.

## A2 · Run the APK in the sandbox + log behaviour

One command does the whole sequence. **Allow ~3 minutes**; the emulator boot is
most of it.

```bash
python -m practicals.p3_malware.sandbox.detonate --sha <first-8-of-id> --seconds 60
```

What scrolls past, and what to narrate as it does:

| Phase | On screen | Say |
|---|---|---|
| fake internet up | `DNS udp/5353, catch-all tcp/8080` | "the malware's internet is now this laptop" |
| emulator boots | a phone window appears | "fresh disk, wiped at the end" |
| containment | the iptables table | "this is the CuckooDroid replacement" |
| **verify** | `ping 8.8.8.8 : rejected` | "**proof**, before anything is installed" |
| install | `Success` | "permissions pre-granted — we're asking what it does with them, not whether it can trick a dialog" |
| trace | `[api] …` / `[syscall] …` lines | "Java API calls and libc syscalls, live" |
| stimulate | `poked: boot broadcast` … | "it's waiting for a trigger, so we give it one" |
| net | `[net] {"kind":"dns","qname":"…"}` | **the money shot** — that is its real C2 domain, and it never reached it |

Four artefacts land in `artifacts/sandbox/<id>/`:

```
frida.jsonl   API calls + syscalls, with arguments
net.jsonl     every DNS question, every TCP connection, first bytes of each
run.pcap      packet capture — open in Wireshark
logcat.txt    the guest's own log
```

**If it is misbehaving live**, run the pieces by hand instead:

```bash
python -m practicals.p3_malware.sandbox.avd boot --pcap /tmp/run.pcap
python -m practicals.p3_malware.sandbox.avd contain
python -m practicals.p3_malware.sandbox.avd verify
python -m practicals.p3_malware.sandbox.detonate --sha <id> --reuse --seconds 45
```

## A3 · Wireshark

```bash
wireshark artifacts/sandbox/<id>/run.pcap
```

Filter to `dns` and show the query for the C2 domain, then follow a TCP stream
to `10.0.2.2:8080` and show the request the sample tried to send. Explain that
the destination is our own listener — the packet you are looking at is exactly
what would have gone to the criminal server.

## A4 · Extract & vectorise the features

```bash
python -m practicals.p3_malware.sandbox.features --sample <id> --compare
```

Two tables come out. The first is the observed feature vector — counts of API
calls, syscalls, file opens, DNS queries, unique ports, plus binary behaviour
flags. The second is the one that matters:

```
behaviour          static predicted   sandbox observed   verdict
dynamic_dexload                   1                  1   agree
crypto                            1                  1   agree
device_admin                      1                  0   not triggered in window
contacted_network                 1                  1   agree
```

**Verified dry run — Cerberus `477b37aa`, 60 s, 2026-08-02.** Real numbers from
an actual contained detonation, so you know what "working" looks like:

| Artefact | Size | What it holds |
|---|---|---|
| `frida.jsonl` | 86 KB | 597 events — 548 Java API calls, 47 libc syscalls |
| `net.jsonl` | 78 KB | 19 DNS queries, 9 domains, 89 connections, 28,619 bytes sent |
| `run.pcap` | 8.0 MB | the same traffic for Wireshark |
| `logcat.txt` | 784 KB | guest log |

The line to point at is the C2 resolving into the sinkhole rather than the
internet:

```
java.net.Socket.connect  androidradio.life/10.0.2.2:443
```

`androidradio.life` is Cerberus's real command-and-control domain. It resolved
to `10.0.2.2` — our fake internet — which is containment doing its job *and*
the C2 revealing itself in the same line. Static-vs-observed came out 4 agree,
4 "not triggered in window", 0 runtime-only.

**How to read it, and say this before sir says it:** `static 1 / observed 0` is
usually *not* a static false positive — it much more often means the trigger
never fired inside a 60-second window, which for a trigger-based trojan is
completely normal. The genuinely interesting cell is the reverse:
`observed 1 / static 0`, "RUNTIME ONLY", meaning something appeared at runtime
that was not visible in the shipped dex. That is exactly what a packer does, and
it is the argument for doing dynamic analysis at all.

## A5 · Train the models

The full corpus is already extracted, so training is fast. Do **not** rebuild
features live — the deep pass is the heaviest job in the project.

```bash
python -m practicals.p3_malware.train        # RF + XGBoost on static / dynamic / hybrid
python -m practicals.p3_malware.train_deep   # CNN, LSTM, SVM, RF+LSTM ensemble
```

Results to have on screen (macro-F1, 602 samples, 7 categories):

| View | Model | random split | **grouped split** |
|---|---|---|---|
| static | XGBoost | 0.6656 | **0.4503** |
| static | Random Forest | 0.6952 | 0.4182 |
| dynamic | XGBoost | 0.6281 | 0.3435 |
| **hybrid** | **Random Forest** | 0.7001 | **0.4573** |
| hybrid + deep | Random Forest | **0.7338** | 0.4547 |
| — CNN on dex bytes | | 0.2880 | 0.1457 |
| — LSTM on API sequence | | 0.4376 | 0.1971 |
| — SVM (RBF) on structured features | | 0.7054 | 0.4303 |
| — ensemble RF + LSTM | | 0.5480 | 0.2511 |

**Quote the grouped number.** `random` lets samples from one malware family land
in both train and test, and families are near-duplicates of themselves, so it
leaks. `grouped` holds an entire family out — it estimates performance on a
family you have never seen, which is the only number that means anything
operationally. The gap between the two columns *is* a result, not a defect.

Be ready for "why is the CNN so bad?" — 602 samples is far too few to train a
convolutional network from scratch on dex bytes, and the byte image has no
translation invariance for a convolution to exploit. It is in the deck because
the brief names it, and reporting that it loses to a Random Forest on tabular
features is the honest outcome.

---

# Part B — P3b: Hybrid Approach

## B1 · Feature fusion

Already visible in the A5 table: `static` and `dynamic` are concatenated into
`hybrid`. Grouped macro-F1 goes **0.4182 → 0.4573** for the Random Forest — a
real gain, and the ordering holds under the grouped split, which is the one that
matters.

The gain is modest and you should say why rather than oversell it: our "dynamic"
columns are statically recovered from the same APK, so the two views share
evidence. Fusing *observed* sandbox behaviour — the A4 vector — with static
features would be a genuinely independent second view. Detonating all 602
samples at roughly 3 minutes each is about 30 hours of runtime; that is the
honest reason it is one sample and not the corpus.

## B2 · Ensemble

```bash
python -m practicals.p3_malware.train_deep
```

`p3dl_ensemble_rf_lstm` is the RF + LSTM ensemble the brief names: 0.5480 random
/ 0.2511 grouped. It is **worse than the Random Forest alone** (0.7001 / 0.4573),
because averaging a strong model with a much weaker one drags it down. Present
that as the finding. An ensemble is not automatically better, and being able to
say why is worth more than a number that flatters.

## B3 · The three named challenges

### Obfuscation → JADX

**Use this sample — it is the most obfuscated one in the corpus.** Most samples
are not obfuscated at all (median method-rename ratio is 0.044), so picking at
random will show you clean, readable Java and undercut the point:

```bash
python -m practicals.p3_malware.sandbox.quarantine --sha 34be4349
tools/jadx/bin/jadx-gui artifacts/quarantine/34be4349*.quarantined
```

`34be4349…` is **DomesticKitten** (spyware, package `com.apps.amaq`):
**61% of classes and 68% of methods renamed** — 703 of its 932 classes are down
to one or two letters (`La;`, `Laa;`, `Lzc;`, `Lyp;`). Runner-up if you want a
banker instead: `ef767f1c` (MysteryBot, 76% of methods renamed).

Show the class tree in the left pane, open one, and let the wall of `a.a.a()`
speak for itself.

**Then turn the screenshot into a measurement.** A decompiler window is an
anecdote; the same decompile scored against the feature table is evidence:

```bash
python -m practicals.p3_malware.sandbox.deobfuscate --sha 34be4349 --compare
python -m practicals.p3_malware.sandbox.deobfuscate --sha ff8aaf49 --compare   # contrast
```

This decompiles the APK, counts how many recovered classes are down to one or
two characters, and checks the five static `obf_*` flags against what actually
appears in the recovered source. The pair is chosen to cut both ways:

| Sample | Classes recovered | 1–2 char names | Verdict |
|---|---|---|---|
| `34be4349` DomesticKitten | 878 | **78.5 %** | OBFUSCATED |
| `ff8aaf49` FinSpy | 9,883 | 8.1 % | not obfuscated |

*(78.5 % is JADX's view — recovered `.java` files, excluding generated `R` and
`BuildConfig`. The 61 % / 703-of-932 figure above is Androguard counting every
class in the dex. Different denominators, same conclusion; quote whichever tool
you are showing.)*

**All five `obf_*` flags agree with the recovered source on both samples** —
10/10. That is the sentence worth saying: the static extractor never executed or
decompiled anything, and a decompiler independently confirms what it claimed.

> One honest caveat if asked: an APK ships its dependencies, so `android.support.*`
> is decompiled and counted too. That is why the patterns are narrow — a loose
> pattern "finds" malware in every app, including benign ones. An early version of
> this check matched `.loadClass(`, which flagged dynamic code loading on a sample
> that never loads new code, because `Fragment.instantiate` in the support library
> uses it. Reflection is not the same thing as loading a new dex.

Then make the point:

> Our features never depend on those names. `extract_deep.py` resolves the
> **call graph** — which framework API is invoked from where. Renaming your own
> class does not rename `Landroid/telephony/SmsManager;->sendTextMessage`,
> because that name is fixed by the platform. Obfuscation defeats a signature;
> it does not defeat a call graph.

And it is *measured*, not just survived: `obf_class_ratio` and
`obf_method_ratio` are features in their own right, and they separate the
categories — mean method-rename ratio runs **adware 0.265, fraud/SMS 0.217,
spyware 0.206, banker 0.148, dropper 0.119, miner 0.083, ransomware 0.044**
across the 616 samples in `p3_deep.parquet`. Ad-fraud SDKs are packed and
renamed as a matter of course; ransomware barely bothers, because it announces
itself to the victim anyway.

### Zero-day → continual retraining / online learning

```bash
python -m practicals.p3_malware.online
```

Trains on year *N*, tests on year *N+1*, across 2018→2022 — a real temporal
split, not a shuffle.

| Strategy | mean of per-year macro-F1 | pooled macro-F1 |
|---|---|---|
| frozen (train once, never update) | 0.2984 | 0.2495 |
| retrained from scratch each year | 0.3476 | 0.3369 |
| **online SGD (incremental)** | **0.3934** | 0.3370 |

**Know which column you are quoting** — `p3_online_learning.json` reports both
and they say slightly different things. The **mean of per-year scores** treats
each year equally, and there online learning wins outright (+0.046 over annual
retraining, +0.095 over frozen). **Pooled** concatenates every prediction, so
big years dominate, and there online and retraining tie at 0.337. What survives
both readings: **updating beats not updating, by roughly +0.09 macro-F1.** Which
update strategy wins is not settled by this data.

The absolute numbers are low because predicting *next year's* malware families
from *this year's* is genuinely hard — that is the zero-day problem stated
numerically, not a broken model.

### Evasion → adversarial training

```bash
python -m practicals.p3_malware.adversarial
```

Threat model: white-box, **add-only** perturbation — the attacker may flip a
binary feature 0→1 but never 1→0, because malware cannot drop the capabilities
it exists to use. Budget: 5 features added, from a 60-candidate shortlist out of
154 attackable features.

| | clean | under attack |
|---|---|---|
| undefended | 0.4206 | **0.1402** |
| adversarially trained | 0.3938 | **0.2549** |

Adding five features to each sample collapses the undefended model by two
thirds. Adversarial training buys back **+0.115** macro-F1 under attack for a
cost of **−0.027** clean — the standard robustness/accuracy trade, measured
rather than asserted.

**Why not the GAN the slide suggests:** 602 samples is far too few to fit a
generator, and an unconstrained GAN emits feature vectors no real APK could
have — a "sample" with `sendTextMessage` but no SMS permission. The add-only
attack is weaker in theory and *valid* in practice. Have this answer ready; it
is the most likely single question on the whole practical.

---

## Suggested running order (~20 minutes)

| Min | Step | Command |
|---|---|---|
| 0–2 | What we substituted and why | *the table at the top* |
| 2–4 | Containment story | *the diagram* |
| 4–6 | A1 static — manifest + permissions | `quarantine --list` / `--sha` |
| 6–11 | A2 detonate, narrate live | `detonate --sha <id> --seconds 60` |
| 11–13 | A3 Wireshark — the C2 lookup | `wireshark …/run.pcap` |
| 13–15 | A4 vectorise + static-vs-observed | `features --sample <id> --compare` |
| 15–17 | A5 results table, grouped vs random | *pre-run, on screen* |
| 17–18 | B1/B2 fusion + ensemble | *same table* |
| 18–20 | B3 obfuscation / zero-day / evasion | `jadx-gui`, *pre-run numbers* |

**Pre-run before sir walks in:** `train.py`, `train_deep.py`, `online.py`,
`adversarial.py`. They are all fast from cached features, but nobody wants to
watch a progress bar. Have the reports open. Do the emulator live — that is the
part worth watching.

**Have a fallback.** Emulators pick their moments. Do one full dry run the night
before, keep `artifacts/sandbox/<id>/` from that run, and if the live boot
misbehaves switch to A3/A4 on the saved logs. The workflow is still fully
demonstrated; only the boot animation is missing.

---

## Cleanup

```bash
python -m practicals.p3_malware.sandbox.quarantine --clean   # remove extracted APKs
python -m practicals.p3_malware.sandbox.avd kill             # stop the emulator
```

`detonate.py` already does both on exit, including on failure. Run them anyway
if a session was interrupted — `--clean` is the one that matters, because it is
what takes the live sample back off the disk.
