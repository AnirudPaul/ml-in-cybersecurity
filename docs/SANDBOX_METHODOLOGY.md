---
layout: default
title: Sandbox Methodology
---

# Dynamic Analysis & Sandboxing — methodology

Supporting document for **P3 / Hybrid Approach**. It states plainly what was and
was not done, and gives the full procedure for doing the dynamic half properly.

> **Update — a working sandbox now exists.** Section 4 of this document used to
> be purely hypothetical. It has since been built: `practicals/p3_malware/sandbox/`
> boots a contained Android 9 emulator, hooks a sample with Frida and captures
> its traffic. **[P3_LIVE_DEMO.md](P3_LIVE_DEMO.md)** is the runbook.
> What has *not* changed is the scope: the 602-row feature table the models
> train on is still built by static recovery. The sandbox runs one sample at a
> time, which is enough to *validate* that shortcut, not to replace it.

---

## 1. What the brief asks for vs what was done

| Brief | Status |
|---|---|
| Run APK in Sandbox (CuckooDroid) | ⚠️ **rebuilt** — emulator + `iptables` containment (`sandbox/avd.py`); CuckooDroid itself is Python 2 and unmaintained |
| Log behaviour (syscalls, network traffic) | ✅ **done, per sample** — `sandbox/detonate.py` |
| Frida — dynamic API tracing | ✅ **done** — `sandbox/hooks.js`, Java + libc layers |
| strace — syscall monitoring | ⚠️ **equivalent** — the libc layer of the same Frida agent |
| Wireshark — traffic capture | ✅ **done** — emulator `-tcpdump` → `run.pcap` |
| Androguard / MobSF — static analysis | ✅ **done** (Androguard) |
| Extract & vectorize features | ✅ **done** — corpus-wide, plus `sandbox/features.py` per run |
| Feature fusion (static + dynamic) | ✅ **done**, with predicted dynamic features |
| Train ensemble model | ✅ **done** (RF + XGBoost, plus CNN / LSTM / SVM) |

## 2. Why the corpus was not executed wholesale

The corpus contains live, fully functional Android malware: Anubis and Cerberus
(banking trojans with credential-overlay and SMS-interception capability),
FinSpy and Monokle (commercial surveillance implants), FluBot (SMS worm),
ransomware families, and RATs with active command-and-control code. Executing
these carelessly means:

- **Host compromise** — several samples include root exploits and dropper stages.
- **Joining a live botnet** — C2 infrastructure for some families is still active;
  an infected emulator becomes a real node.
- **Real-world harm to third parties** — SMS worms send actual messages to actual
  phone numbers, at the operator's cost.
- **Contacting attacker infrastructure from a university network**, which is both
  a security-policy violation and a way to get an IP range blacklisted.

The sandbox added later addresses every item on that list — all egress is
redirected to a fake internet on the host, so no packet reaches real C2
infrastructure, and the guest disk is wiped between runs. What it does *not*
change is the arithmetic: a run is ~3 minutes, so 602 samples is roughly 30
hours of babysitting, and each one needs a human to notice when a sample sits
inert waiting for a trigger. Bulk extraction therefore stays static, and the
sandbox is used to check that decision on individual samples.

## 3. What was done instead, corpus-wide

Runtime behaviour was **recovered statically** — read out of the manifest and dex
rather than observed during execution.

```mermaid
flowchart LR
    subgraph OBS ["Observed behaviour (not done)"]
    A["Execute APK"] --> B["strace / Frida / tcpdump"]
    B --> C["What it DID do<br/>on this run"]
    end

    subgraph PRED ["Predicted behaviour (what we did)"]
    D["Parse manifest + dex"] --> E["triggers, embedded C2,<br/>persistence & obfuscation APIs"]
    E --> F["What it IS WIRED to do<br/>on any run"]
    end

    C --> G["Feature vector"]
    F --> G
    G --> H["Fusion + training<br/>(identical code)"]

    style A fill:#7f1d1d,color:#fff
    style D fill:#14532d,color:#fff
```

| Behaviour question | Observed by | Predicted by (what we used) |
|---|---|---|
| When does it activate? | sandbox event log | intent-filter actions (`BOOT_COMPLETED`, `SMS_RECEIVED`) |
| Who does it contact? | tcpdump / Wireshark | URLs + IP literals in the dex string table |
| Does it persist? | process monitor | `DeviceAdminReceiver`, foreground services, `AlarmManager` |
| Does it hide? | UI observation | `setComponentEnabledSetting` (icon hiding) |
| Does it evade analysis? | emulator-detection triggers | emulator/root check strings, packing entropy |
| Does it load more code? | strace `openat`/`mmap` | `DexClassLoader`, `PathClassLoader` |

### The honest framing for your slide

> The dynamic features are **behaviour-predictive, not behaviour-observed**. They
> describe what each sample is *wired* to do at launch, recovered without
> execution. They are a defensible proxy, not a substitute for sandbox traces.

### Limits of the proxy — say these out loud

1. **Packed/encrypted payloads defeat it.** If the real payload is decrypted at
   runtime, its API calls are not in the dex to be found. `dex_entropy` flags
   packing but cannot read through it.
2. **Presence ≠ execution.** A `sendTextMessage` reference may sit in dead code or
   an unused library. A sandbox proves it actually fired.
3. **No C2 dialogue.** Real traces capture what the server *replies*, and what the
   second-stage payload does. This is exactly why `dropper_downloader` scores
   only 2% recall — a dropper reveals itself when it downloads.
4. **No behavioural sequencing.** Sandboxes yield ordered syscall traces suited to
   LSTMs; a static profile is an unordered bag of capabilities.

---

## 4. How to do it properly — full procedure

This section was written as a specification before anything was built. It is
kept as written because it is the reasoning; **the implementation now exists**
and follows it closely, with the deviations noted at 4.6. To run it, use
[P3_LIVE_DEMO.md](P3_LIVE_DEMO.md).

### 4.1 Isolation requirements (non-negotiable)

```mermaid
flowchart TD
    A["Dedicated analysis host<br/>(not your daily machine)"] --> B["Type-2 hypervisor VM<br/>snapshot before each run"]
    B --> C["Host-only network"]
    C --> D["INetSim / FakeNet-NG<br/>simulates DNS, HTTP, SMTP"]
    D --> E["No route to internet<br/>or campus LAN"]
    E --> F["Android emulator (AVD)<br/>inside the VM"]
    F --> G["Run ONE sample"]
    G --> H["Collect logs → host<br/>via read-only share"]
    H --> I["Restore snapshot<br/>before next sample"]

    style E fill:#7f1d1d,color:#fff
    style I fill:#14532d,color:#fff
```

**Rules:** never analyse on a machine holding real data; snapshot-restore between
every sample (malware persists); block all egress and fake the services instead;
keep an air-gapped record of hashes analysed.

### 4.2 Toolchain

| Tool | Role | Typical invocation |
|---|---|---|
| **CuckooDroid** | orchestration, reporting | `cuckoo submit --platform android sample.apk` |
| **Android emulator** | execution target | `emulator -avd analysis -no-snapshot-save -writable-system` |
| **Frida** | API hooking | `frida -U -f com.target -l hooks.js --no-pause` |
| **strace** | syscalls | `adb shell strace -f -p <pid> -o /sdcard/trace.log` |
| **tcpdump/Wireshark** | traffic | `adb shell tcpdump -i any -w /sdcard/cap.pcap` |
| **MobSF** | static+dynamic report | web UI or REST API |

### 4.3 Per-sample procedure

1. Restore the clean emulator snapshot.
2. Start `tcpdump` and `logcat` capture.
3. Install: `adb install -r sample.apk`.
4. Attach Frida with a hook script covering SMS, telephony, crypto, file and
   network APIs.
5. Launch the main activity; run **10–15 minutes** (many samples sleep first to
   defeat short sandbox runs).
6. Stimulate: simulate reboot, incoming SMS, connectivity change, screen unlock —
   these fire the exact triggers our static profile only *predicts*.
7. Pull `trace.log`, `cap.pcap`, `logcat.txt`, Frida output.
8. Restore snapshot.

### 4.4 Turning traces into features

```mermaid
flowchart LR
    A["strace log"] --> B["syscall n-gram counts<br/>open/read/write/socket/exec"]
    C["Frida hook log"] --> D["API call frequency<br/>+ ORDERED sequence"]
    E["pcap"] --> F["unique dst IPs, ports,<br/>DNS queries, bytes out,<br/>TLS SNI, beacon interval"]
    G["logcat"] --> H["crashes, permission denials,<br/>dynamic-load events"]

    B --> I["Dynamic feature vector"]
    D --> I
    F --> I
    H --> I

    I --> J["Concatenate with<br/>static vector"]
    J --> K["Ensemble:<br/>RF/XGBoost on counts<br/>+ LSTM on API sequence"]
```

**This replaces `extract_dynamic.py` only.** `train.py` needs no changes — it
reads whatever columns the dynamic parquet contains. That is why the fusion is
built as a join on `sha256`.

### 4.5 Expected improvement

The categories that should gain most are the ones static analysis handles worst:

- **`dropper_downloader`** (currently 2% recall) — a dropper is defined by the
  download, which only happens at runtime.
- **Packed samples** — the unpacked payload is visible in memory during execution.
- **`miner`** — sustained CPU and stratum-protocol traffic are unmistakable
  dynamically and nearly invisible statically.

### 4.6 Where the built sandbox deviates from 4.1–4.4

Four honest differences between the specification above and
`practicals/p3_malware/sandbox/`:

| Spec said | Built instead | Why |
|---|---|---|
| Dedicated analysis host, nested VM | the developer's Kali machine, emulator only | The containment is at the network and disk layer, not a second hypervisor. The residual risk is a QEMU escape — real, rare, and worth stating rather than hiding. |
| INetSim / FakeNet-NG | `sandbox/inetsim_lite.py`, ~180 lines | We need A records and byte streams for thirty seconds. A full service emulator is a large dependency for that. |
| snapshot-restore between samples | `-wipe-data -no-snapshot-save` every boot | Same guarantee, one flag: the disk never survives a run in the first place. |
| 10–15 minute runs | 60 seconds by default (`--seconds`) | Long enough for a live demo, and short enough that a sleeping sample is obvious. Raise it for real analysis — many samples deliberately idle to outlast a sandbox. |

The last row is the one that most affects results, and it shows up directly in
the `--compare` output as "not triggered in window".

---

## 5. Handling the challenges from the brief

| Challenge | Brief's solution | Status |
|---|---|---|
| Obfuscation | JADX, Frida deobfuscation | ✅ **both** — JADX 1.5.6 and Frida are now installed and used in the live demo, *and* `extract_deep.py` sidesteps the problem they solve. See below. |
| Zero-day malware | continual retraining / online learning | ✅ **implemented** — `online.py`. Retraining is worth **+0.049 macro-F1** over a frozen model across the 2018→2022 timeline. |
| Evasion techniques | adversarial training, GANs | ✅ **implemented** — `adversarial.py`. Attack costs the undefended model **−0.28 macro-F1**; adversarial training recovers **+0.115**. GAN deliberately not used — reason below. |

### Obfuscation — the tools, and the reason the features do not depend on them

JADX decompiles to Java and Frida instruments a running app. Both are now
available (`tools/jadx`, `tools/frida-venv`) and both appear in the live demo:
JADX to *show* the mangled class names, Frida to show the real API call
happening behind them at runtime.

Neither, though, is what a classifier consumes — JADX produces Java source for a
human to read, one app at a time. So the argument below still stands, and it is
the one to make in the viva:

What obfuscation actually breaks is **string matching** — `extract_static.py`
asking "does `sendTextMessage` appear in the dex?" fails the moment names are
renamed or the payload is encrypted. `extract_deep.py` answers a different
question: it disassembles the bytecode and resolves the call graph, so a feature
means "there is an instruction here that *invokes* this method". Renaming your own
classes does not hide a call into the Android framework, because those names are
fixed by the platform. That is a genuine mitigation, just not the named tool.

Obfuscation is also measured rather than only defended against: `obf_class_ratio`
and `obf_method_ratio` quantify ProGuard-style renaming, and they differ sharply
by category (adware 0.259 vs ransomware 0.059 method-rename ratio).

### Zero-day and evasion — what was actually done

`online.py` walks a deployment timeline year by year and compares a **frozen**
model, one **retrained** from scratch each year, and an **online** `partial_fit`
learner. The frozen model decays to 0.20 macro-F1 by 2021; the incremental model
does best overall at 0.3934.

`adversarial.py` implements a **white-box, add-only mimicry attack**: binary
features may be flipped 0→1 but never 1→0, because malware cannot drop the
capabilities it exists to use. Adding an average of 2.3 features drops the
undefended model from 0.669 to 0.305 accuracy. Retraining on adversarial examples
recovers most of the loss at a small cost on clean data.

**A GAN was deliberately not used.** With 602 samples and 179 features a generator
would model noise, and it would emit unconstrained vectors that no real APK could
produce — hardening against those hardens against nothing. The constrained
feature-space attack is both more realistic and a stricter test.

---

## 6. One-line summary for the presentation

> Static analysis was performed with Androguard on 620 real APKs, entirely in
> memory. The dynamic half of the **corpus-wide** feature table is **recovered
> statically rather than observed**, because detonating 602 live banking trojans
> and surveillance implants is ~30 hours of supervised runtime, not a shortcut
> worth taking. A contained sandbox — emulator, Frida hooks, sinkholed network,
> packet capture — is built and used on **individual** samples to validate that
> recovery: see [P3_LIVE_DEMO.md](P3_LIVE_DEMO.md). The fusion pipeline joins on
> `sha256`, so observed traces drop straight in alongside the predicted ones.
