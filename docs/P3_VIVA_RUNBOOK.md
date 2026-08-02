# P3 · One-Sample Live Runbook

**Purpose.** Everything needed to demonstrate P3a and P3b in front of Dr. Hemraj
using **one APK, start to finish**. Commands in order, what each one proves, and
what the output should look like.

The sample is **APK 256 — Cerberus `477b37aa`** — a banking trojan that poses as a radio
app (`com.radiofun.app`). Every number below came from an actual contained run,
not from an expectation.

> **Total runtime: about 6 minutes.** The 60-second detonation is the only part
> that has to happen live; everything else is fast enough to narrate over.

---

## The flow

```mermaid
flowchart TD
    A["<b>0 · Preflight</b><br/>versions + KVM + no stale emulator"] --> B

    subgraph P3A ["P3a · Static → Dynamic → Model"]
        B["<b>1 · Static analysis</b><br/>quarantine.py + Androguard<br/><i>permissions, APIs, no execution</i>"]
        B --> C["<b>2 · Detonate, 60s</b><br/>detonate.py<br/><i>emulator + Frida + sinkhole + pcap</i>"]
        C --> D["<b>3 · Wireshark</b><br/>open run.pcap<br/><i>the traffic at packet level</i>"]
        D --> E["<b>4 · Vectorise</b><br/>features.py --compare<br/><i>static predicted vs observed</i>"]
    end

    E --> F

    subgraph P3B ["P3b · Hybrid + the three challenges"]
        F["<b>5 · Fusion + ensemble</b><br/>static ⊕ dynamic → RF / XGBoost / LSTM"]
        F --> G["<b>6a · Obfuscation</b><br/>deobfuscate.py --compare"]
        G --> H["<b>6b · Zero-day</b><br/>online.py"]
        H --> I["<b>6c · Evasion</b><br/>adversarial.py"]
    end

    I --> J["<b>7 · Teardown</b><br/>quarantine --clean"]

    style A fill:#37474f,color:#fff
    style C fill:#b71c1c,color:#fff
    style E fill:#1b5e20,color:#fff
    style J fill:#37474f,color:#fff
```

---

## 0 · Preflight

Run this **before sir walks in**, not during. It fails loudly if anything is off.

```bash
cd ~/Documents/"ML in cyber"

tools/jadx/bin/jadx --version                    # 1.5.6
tools/frida-venv/bin/frida --version             # 16.7.19  (must match frida-server)
~/Android/sdk/emulator/emulator -accel-check     # "KVM ... is installed and usable"
~/Android/sdk/platform-tools/adb devices         # expect an EMPTY list

# no emulator left running from a previous rehearsal
pgrep -f "emulator -avd" && ~/Android/sdk/platform-tools/adb emu kill
```

> **If `adb devices` is not empty, stop and kill it.** A reused emulator has no
> fresh `-wipe-data` disk and no new pcap, and the run will be misleading.

---

## 1 · Static analysis — code and manifest, without executing

**Claim being demonstrated:** *"Analyse the app's code and manifest without
execution."*

```bash
python -m practicals.p3_malware.sandbox.quarantine --sha 477b37aa
```

Extraction takes under a second — the family name in the feature table says
which of the 317 encrypted archives to decrypt, so we do one, not all of them.

**Say the containment design out loud here**, because it is the part that shows
judgement: the sample lands in `artifacts/quarantine/` as
`....apk.quarantined`, mode `0600`, no execute bit. It is the only place in the
whole project a sample is written to disk, and a stray double-click on the host
does nothing.

Then read the manifest — Androguard, no execution:

```bash
python - <<'PY'
from androguard.core.apk import APK
from loguru import logger; logger.remove()
a = APK("artifacts/quarantine/477b37aa15058e1ac8167de3260a2400.apk.apk.quarantined")
print("package    :", a.get_package())
print("main       :", a.get_main_activity())
print("perms      :", len(a.get_permissions()))
for p in sorted(a.get_permissions()):
    print("   ", p.replace("android.permission.", ""))
print("services   :", len(a.get_services()))
print("receivers  :", len(a.get_receivers()))
PY
```

**The point to make:** the package is `com.radiofun.app` and it genuinely
contains a working radio app. That is the disguise — and it is why permissions
alone are not a verdict.

---

## 2 · Detonate — run it in the sandbox and log behaviour

**Claim being demonstrated:** *"Run APK in sandbox → log behaviour (system
calls, network traffic)."*

```bash
python -m practicals.p3_malware.sandbox.detonate --sha 477b37aa --seconds 60
```

This is the one command to let run to completion. In order it will:

| Stage | What appears on screen |
|---|---|
| fake internet | `fake internet up: DNS udp/5353, catch-all tcp/8080` |
| boot | `Android is up (22s)` |
| containment | `udp/53 -> 10.0.2.2:5353`, `tcp/* -> 10.0.2.2:8080`, rest REJECTed |
| **verify** | `ping 8.8.8.8 : rejected` ← **do not skip past this line** |
| instrument | `SELinux: Enforcing -> Permissive`, `frida-server: running` |
| install | `installed (runtime permissions pre-granted)` |
| trace | 60 s of live `[api ]` and `[syscall]` lines scrolling |

**The line to stop on and point at:**

```
[api    ] java.net.Socket.connect  androidradio.life/10.0.2.2:443
```

`androidradio.life` is Cerberus's real command-and-control domain. It resolved
to `10.0.2.2` — *our* fake internet — so in a single line you are showing both
that containment worked and that the C2 exposed itself.

**Expected totals:** 597 Frida events · 19 DNS queries · 89 connections · 8 MB pcap.

> **Two honest caveats to volunteer before you are asked.**
> Permissions are pre-granted with `install -g`: on a real phone the victim
> would have to tap Allow, and we are asking "what does it do with what it asks
> for", not "can it socially-engineer a dialog". And the emulator is x86_64,
> so **187 of the 648 samples ship ARM-only native libraries and cannot be
> installed at all** — this sample is one of the 461 that can.

---

## 3 · Wireshark

**Claim being demonstrated:** *"Wireshark — network traffic analysis."*

```bash
wireshark artifacts/sandbox/477b37aa*/run.pcap &
```

The emulator wrote this itself via `-tcpdump`, so there is no host interface
capture and no `sudo`. Useful display filters:

```
dns                                  # every lookup the sample made
tls.handshake.extensions_server_name # the C2 domain in the SNI, unencrypted
tcp.flags.syn == 1 && tcp.flags.ack == 0
```

**The point:** every destination is `10.0.2.2`. The malware believed it reached
its C2; nothing left the machine.

---

## 4 · Extract & vectorise → static vs observed

**Claim being demonstrated:** *"Extract & vectorise features."*

```bash
python -m practicals.p3_malware.sandbox.features --sample 477b37aa --compare
```

The second table is the one that matters:

```
        behaviour  static predicted  sandbox observed                 verdict
  dynamic_dexload                 1                 0 not triggered in window
           crypto                 1                 0 not triggered in window
           base64                 1                 1                   agree
       reflection                 1                 1                   agree
      native_exec                 1                 0 not triggered in window
     device_admin                 0                 0                   agree
        hide_icon                 1                 0 not triggered in window
contacted_network                 1                 1                   agree
```

**Say this before sir does:** `static 1 / observed 0` is usually **not** a static
false positive — it means the trigger never fired inside a 60-second window,
which for a trigger-based banking trojan is entirely normal. The genuinely
interesting cell would be the reverse, `observed 1 / static 0`, meaning
something appeared at runtime that was not in the shipped dex. Here there are
none, which is the result you want: the static shortcut is not inventing
behaviour.

---

## 5 · P3b · Feature fusion and the ensemble

**Claim being demonstrated:** *"Combine static and dynamic features. Train an
ensemble."*

```bash
python -m practicals.p3_malware.train --views static dynamic hybrid hybrid_deep
```

Pre-computed results are already in `artifacts/reports/`, so this does not have
to run live. Report the headline: **RF on `hybrid_deep` = 0.7338** under a random
split, **0.4573** under a grouped (family-disjoint) split.

**Quote the grouped number, and explain why it is the honest one.** A random
split lets two samples of the same family sit either side of it, so the model
can recognise the family rather than the behaviour. The grouped split forbids
that, and the score roughly halves. The gap *is* the finding.

---

## 6 · The three named challenges

### 6a · Obfuscation → JADX

```bash
python -m practicals.p3_malware.sandbox.deobfuscate --sha 34be4349 --compare  # obfuscated
python -m practicals.p3_malware.sandbox.deobfuscate --sha ff8aaf49 --compare  # contrast
```

| Sample | Classes | 1–2 char names | Verdict |
|---|---|---|---|
| `34be4349` DomesticKitten | 878 | **78.5 %** | OBFUSCATED |
| `ff8aaf49` FinSpy | 9,883 | 8.1 % | not obfuscated |

**All five `obf_*` flags agree with recovered source on both — 10/10.** The
static extractor never executed or decompiled anything, and a decompiler
independently confirms it.

Then the argument: *obfuscation defeats a signature, not a call graph.*
Renaming your own class does not rename
`Landroid/telephony/SmsManager;->sendTextMessage`, because the platform owns
that name.

### 6b · Zero-day → online learning

```bash
python -m practicals.p3_malware.online
```

Year-by-year timeline: frozen **0.2984** → retrained **0.3476** → online SGD
**0.3934**. Retraining is worth +0.049; online learning wins.

### 6c · Evasion → adversarial training

```bash
python -m practicals.p3_malware.adversarial
```

Add-only mimicry attack (binary flags 0→1 only, because malware cannot *drop*
capabilities it needs). Undefended **0.4206 → 0.1402** under attack; adversarial
training recovers **+0.115** for −0.027 on clean data.

> **On GANs, if asked:** deliberately rejected. 602 samples is far too few to
> train one, and it would generate impossible APKs — feature vectors that no
> real Android package could produce. The add-only constraint is the honest
> threat model.

---

## 7 · Teardown

```bash
python -m practicals.p3_malware.sandbox.quarantine --clean
~/Android/sdk/platform-tools/adb devices          # expect empty
```

`detonate.py` already uninstalls the app, kills the emulator and discards the
disk (`-wipe-data -no-snapshot-save`). This is the belt-and-braces pass.

---

## If something breaks mid-demo

| Symptom | Cause | Fix |
|---|---|---|
| `Unknown AVD name` | `avdmanager` writes to `~/.config/.android/avd`, `emulator` reads `~/.android/avd` | already fixed in `avd.py` (`ANDROID_AVD_HOME`) |
| `INSTALL_FAILED_NO_MATCHING_ABIS` | sample ships ARM-only native libs | pick a `has_native == 0` sample — see the catalogue |
| Frida hangs, no error | SELinux enforcing, or containment caught loopback | both fixed; if it recurs, `adb shell getenforce` |
| every later `adb shell` hangs | frida-server started without `-D` | kill the emulator and rerun `detonate.py` |
| DNS log full of `_raop._tcp.local` | sinkhole bound to `0.0.0.0`, picking up LAN mDNS | fixed — binds `127.0.0.1` |

**Rehearse the whole thing the night before and keep the `artifacts/sandbox/`
output.** If the emulator misbehaves on the day, you still have a real run to
walk through.

---

## Related

- [P3_LIVE_DEMO.md](P3_LIVE_DEMO.md) — the fuller runbook, all samples and options
- [P3_SAMPLE_CERBERUS.md](P3_SAMPLE_CERBERUS.md) — deep dive on this sample
- [P3_MALWARE_SHIVOM.md](P3_MALWARE_SHIVOM.md) — the practical write-up
- [P3_APK_CATALOGUE.md](P3_APK_CATALOGUE.md) — all 648 APKs numbered, with what each one does
- `artifacts/reports/p3_sample_catalogue.xlsx` — the same as a spreadsheet
