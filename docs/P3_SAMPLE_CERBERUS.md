# Sample Deep Dive · Cerberus `477b37aa`

The one sample carried end to end through P3a and P3b. Everything here is
either read from the APK or recorded during a real contained detonation on
**2026-08-02** — nothing is illustrative.

| | |
|---|---|
| **Catalogue entry** | **APK 256** — see [P3_APK_CATALOGUE.md](P3_APK_CATALOGUE.md) |
| **Sample ID** | `477b37aa15058e1ac8167de3260a2400` |
| **Family** | Cerberus |
| **Category** | Banking trojan |
| **Year collected** | 2020 |
| **Package** | `com.radiofun.app` |
| **Main activity** | `com.radiofun.app.ActivityMain` |
| **Size** | 5,168 KB |
| **minSdk / targetSdk** | 21 / 28 |
| **Detonatable on x86_64** | **Yes** — pure dex, no ARM-only native libs |
| **Archive** | `sep_cerberus.zip` |

---

## What Cerberus is

A **banking trojan rented as a service** — its authors leased it to other
criminals rather than operating it themselves. Its working method:

1. Wait for the victim to open a real banking app.
2. Draw a **fake login screen** on top of it (`SYSTEM_ALERT_WINDOW`).
3. Capture the credentials typed into that overlay.
4. Use the **accessibility service** to read the screen, log keystrokes, and
   silently grant itself further permissions.
5. Intercept the SMS containing the two-factor code.

It became well known for abusing accessibility to defeat exactly the protections
that were supposed to stop it — the same API Android provides for users with
disabilities.

---

## The disguise, visible in the manifest

This is the single best screen to show. The declared services:

```
com.radiofun.app.service.InternetRadioBrowserService   ← real radio app
com.radiofun.app.service.PlayerService                 ← real radio app
androidx.room.MultiInstanceInvalidationService         ← ordinary library
com.radiofun.app.A11yService                           ← the malware
```

**`A11yService` sits directly beside two genuine radio-streaming services.** The
app really does play internet radio — that is what makes it survive a casual
look, and it is why "does the app work?" is not a security test.

And two boot receivers rather than one:

```
com.radiofun.app.BootBroadcastReceiver
com.radiofun.app.BootReceiver
```

### Only ten permissions — and that is the point

```
ACCESS_NETWORK_STATE      BLUETOOTH            INTERNET
ACCESS_WIFI_STATE         FOREGROUND_SERVICE   WAKE_LOCK
RECEIVE_BOOT_COMPLETED    WRITE_EXTERNAL_STORAGE
SYSTEM_ALERT_WINDOW       ← draw over other apps  (the overlay attack)
REQUEST_INSTALL_PACKAGES  ← install further APKs  (the dropper capability)
```

A radio player plausibly needs eight of these. **Two do not belong**, and they
are the two that matter. There is no `SEND_SMS`, no `READ_CONTACTS`, no
`RECORD_AUDIO` — the permission list is deliberately modest, because a long list
is what gets an app noticed. This is the argument for behavioural features over
permission counting: **a permission-count model would rank this sample as
boring.**

---

## What it actually did — the 60-second trace

597 Frida events: **548 Java API calls, 47 libc syscalls, 2 meta**.
19 DNS queries, 89 TCP connections, 28,619 bytes sent, 8 MB pcap.

### Most-called APIs

| Calls | API | Reading |
|---:|---|---|
| 293 | `java.lang.reflect.Method.invoke` | almost everything goes through reflection |
| 212 | `android.util.Base64.decode` | strings are decoded at runtime, not stored in clear |
| 22 | `java.io.FileOutputStream.<init>` | writing to its private storage |
| 11 | `java.net.Socket.connect` | outbound connections |
| 10 | `java.net.URL.openConnection` | HTTP(S) requests |

**293 reflection calls plus 212 Base64 decodes is the obfuscation signature.**
Rather than calling `SmsManager.sendTextMessage` directly — which a static
scanner would see — it decodes the method name at runtime and invokes it
reflectively. This is precisely why the project resolves the **call graph**
(`extract_deep.py`) instead of matching strings.

### Timeline of the trace

| t (s) | Event |
|---|---|
| 0.10 | Frida agent ready — hooks installed **before** any app code ran |
| 0.19 | 16 Java hooks installed |
| 0.21–0.62 | `chmod` on `files/`, `shared_prefs/`, `databases/` — setting up private storage |
| 0.62 | creates `radio_droid_database` — *the genuine radio app initialising* |
| 9.65 | first `URL.openConnection` |
| 9.70 | rewrites its preferences file |
| **29.70** | **`Socket.connect androidradio.life/10.0.2.2:443`** ← **first C2 contact** |
| 29.73–29.75 | burst of ~10 further connections to the same host |

The C2 burst lands at **t≈29.7 s**, right after the stimulation stage fires
`BOOT_COMPLETED`, `USER_PRESENT` and connectivity broadcasts. That is the whole
justification for `stimulate()`: left alone in a bare emulator with no triggers,
this sample would have looked almost inert.

### The command-and-control server

```
java.net.Socket.connect  androidradio.life/10.0.2.2:443
```

**`androidradio.life`** — a name chosen to sit unremarkably beside a radio app.
It resolved to `10.0.2.2`, our fake internet, so the sample believed it had
reached its operator while nothing left the machine.

Domains requested, separated by intent:

| Domain | Whose |
|---|---|
| **`androidradio.life`** | **the C2** |
| `all.api.radio-browser.info` | the real radio app's station directory |
| `app-measurement.com` | Firebase analytics bundled in |
| `connectivitycheck.gstatic.com`, `www.google.com` | Android's own connectivity probe |
| `dl.google.com`, `www.googleapis.com`, `android.clients.google.com` | platform services |

Only **one of nine** domains is malicious. That ratio is the realistic picture of
malware traffic, and it is why "contacted the network" is a weak feature on its
own.

> **Note on timestamps.** `frida.jsonl` counts from when the agent loads;
> `net.jsonl` counts from when the sinkhole starts, which is before the emulator
> boots. The same C2 contact is t≈29.7 in one file and t≈62.2 in the other.

### Syscalls

`open` 25 · `chmod` 8 · `unlink` 7 · `remove` 5 · `rename` 2

All within `/data/user/0/com.radiofun.app/`. No attempt to touch the SD card, no
`exec`, no root attempt **in this window** — consistent with a trojan that is
still in its reconnaissance phase and waiting for a banking app to appear.

---

## Static prediction vs sandbox observation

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

**4 agree · 4 not triggered · 0 runtime-only.**

Read `static 1 / observed 0` as *"the trigger never fired in 60 seconds"*, not
as a static false positive — `hide_icon` fires after the first successful C2
task, `device_admin` after a user prompt we never answered. The cell that would
genuinely worry us is the reverse, `observed 1 / static 0`, meaning behaviour
appeared at runtime that was not in the shipped dex. **There are none**, which is
the result that validates using static features in bulk.

---

## Why this sample was chosen

Three practical reasons, worth stating if asked:

1. **It installs.** The emulator is x86_64 and 175 of the 606 samples ship
   ARM-only native libraries, so they fail with
   `INSTALL_FAILED_NO_MATCHING_ABIS`. FinSpy `ff8aaf49` — the sample originally
   pencilled in — is one of them. This is one of the 431 that work.
2. **It acts inside 60 seconds.** 3 known C2 hints, 17 embedded URLs, autostarts
   without user interaction.
3. **The disguise is legible.** `A11yService` next to `PlayerService` makes the
   point faster than any slide.

---

## Reproducing this

```bash
python -m practicals.p3_malware.sandbox.detonate --sha 477b37aa --seconds 60
python -m practicals.p3_malware.sandbox.features  --sample 477b37aa --compare
```

Full step-by-step: [P3_VIVA_RUNBOOK.md](P3_VIVA_RUNBOOK.md).
All 606 samples: `artifacts/reports/p3_sample_catalogue.xlsx`.
