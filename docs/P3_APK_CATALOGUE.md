# P3 · APK Catalogue — all 606 samples

Every APK in the corpus, numbered **APK 1 … APK 606**. The archives name their files after the sample's MD5, so these numbers are ours - they exist to make a sample easy to point at.

**Two columns, two different kinds of claim.**

- **What it does** is *measured* - built from the `api_*` capability flags recovered from the sample's own bytecode. "Abuses accessibility service" is there because the call is in the code.
- **Malware type** is the behavioural category, and the family name is the label the collection repo shipped. Families marked **†** have a description written specifically for them; the rest fall back to a generic description of their category, because many of these labels are one-off repo names rather than recognised families. **Do not read a non-† row as a specific claim about that family.**

`x86` marks the samples that can actually be installed on the x86_64 emulator - the rest ship ARM-only native libraries and fail with `INSTALL_FAILED_NO_MATCHING_ABIS`.

Spreadsheet version, with more columns: `artifacts/reports/p3_sample_catalogue.xlsx`

---

## Contents

- [Spyware / surveillance](#spyware-surveillance) — 190 samples
- [Banking trojans](#banking-trojans) — 163 samples
- [Adware / ad fraud](#adware-ad-fraud) — 83 samples
- [SMS fraud & phishing](#sms-fraud-phishing) — 76 samples
- [Droppers & downloaders](#droppers-downloaders) — 72 samples
- [Ransomware](#ransomware) — 14 samples
- [Cryptominers](#cryptominers) — 8 samples

---

## Spyware / surveillance

*190 samples · 131 installable on x86_64*

| # | Sample ID | Family | What it does | x86 |
|---|---|---|---|---|
| APK 1 | `331578141f84b110` | Actionspy | abuses accessibility service; reads device identifiers; enumerates installed apps; loads code at runtime; executes shell commands; hides its launcher icon | — |
| APK 2 | `5f529573d5d4d067` | Actionspy | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; executes shell commands; starts itself at boot | ✅ |
| APK 3 | `ef0ec7f3ba199bd7` | Actionspy | abuses accessibility service; reads SMS; captures the screen; records audio; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; executes shell commands | — |
| APK 4 | `43f6e310e25e0b97` | Ahmythspyware | abuses accessibility service; sends SMS; reads SMS; tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 5 | `7969cc962009177d` | Ahmythspyware | abuses accessibility service; sends SMS; reads SMS; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 6 | `db026fe524d1ce98` | Alienspyware | interacts with the lock screen; reads device identifiers; loads code at runtime; injects JavaScript into WebViews | ✅ |
| APK 7 | `2441b5948a316ac7` | Androrat † | abuses accessibility service; sends SMS; reads SMS; records audio; uses the camera; tracks location; reads device identifiers; enumerates installed apps; attempts root; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 8 | `2733377c14eba0ed` | Androrat † | abuses accessibility service; sends SMS; reads SMS; records audio; uses the camera; tracks location; reads device identifiers; enumerates installed apps; installs other packages; attempts root; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 9 | `909f5ab547432382` | Androrat † | abuses accessibility service; sends SMS; reads SMS; records audio; uses the camera; tracks location; reads device identifiers; enumerates installed apps; installs other packages; attempts root; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 10 | `fde9f84def8925eb` | Androrat † | abuses accessibility service; sends SMS; reads SMS; records audio; uses the camera; tracks location; reads device identifiers; enumerates installed apps; attempts root; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 11 | `732521d712ae0f15` | Backdoor | abuses accessibility service; sends SMS; reads SMS; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 12 | `4f2cce408fc858fb` | Bahamut | records audio; tracks location; reads device identifiers; executes shell commands | ✅ |
| APK 13 | `6ef7ea19a000f257` | Bahamut | abuses accessibility service; captures the screen; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 14 | `9368dd657e410f8a` | Bahamut | records audio; tracks location; reads device identifiers; executes shell commands; hides its launcher icon | ✅ |
| APK 15 | `c02bd4289acacf65` | Bahamut | abuses accessibility service; reads SMS; captures the screen; records audio; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 16 | `ed6e264673601183` | Bahamut | abuses accessibility service; reads SMS; captures the screen; records audio; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 17 | `ff05695741397a69` | Bahamut | abuses accessibility service; reads SMS; captures the screen; records audio; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; installs other packages; hides its launcher icon | ✅ |
| APK 18 | `2dcf0b16bc7cd525` | Belarusprotesters | tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon | — |
| APK 19 | `9edf73b04609e7c3` | Bitterapt | reads SMS; tracks location; reads device identifiers | ✅ |
| APK 20 | `d7c21a239999e055` | Bitterapt | requests device-admin rights; reads SMS; records audio; tracks location; reads device identifiers; enumerates installed apps; hides its launcher icon | ✅ |
| APK 21 | `ea3b4cde5ef86acf` | Bitterapt | abuses accessibility service; requests device-admin rights; sends SMS; reads SMS; records audio; tracks location; reads device identifiers; enumerates installed apps; hides its launcher icon | ✅ |
| APK 22 | `23d81292afe2a554` | Botnetrogue | abuses accessibility service; requests device-admin rights; sends SMS; reads SMS; reads notifications; captures the screen; records audio; uses the camera; tracks location; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 23 | `55123ed4982fa135` | Bouncinggolf | abuses accessibility service; reads SMS; records audio; uses the camera; tracks location; reads the clipboard; reads device identifiers; installs other packages; executes shell commands; injects JavaScript into WebViews | — |
| APK 24 | `48618153df1b2b5b` | Brazilian Androrat | abuses accessibility service; interacts with the lock screen; hides its launcher icon | ✅ |
| APK 25 | `0c4b08bec1251b1e` | Callerspycyberespionage | abuses accessibility service; requests device-admin rights; reads SMS; captures the screen; records audio; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | — |
| APK 26 | `38acf26161a2c642` | Callerspycyberespionage | abuses accessibility service; requests device-admin rights; reads SMS; captures the screen; records audio; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | — |
| APK 27 | `3bf85d0aff5ddc0c` | Callerspycyberespionage | abuses accessibility service; reads SMS; captures the screen; records audio; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 28 | `12ffc87b3239bd30` | Camscanner | records audio; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 29 | `5c6e45db0ffcd38b` | Camscanner | abuses accessibility service; captures the screen; records audio; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 30 | `9452673652cee123` | Caprarat | abuses accessibility service; sends SMS; reads SMS; reads notifications; captures the screen; records audio; uses the camera; tracks location; reads device identifiers; installs other packages; executes shell commands; hides its launcher icon | ✅ |
| APK 31 | `aefaf256916cb229` | Caprarat | abuses accessibility service; sends SMS; reads SMS; records audio; uses the camera; tracks location; reads device identifiers; installs other packages; executes shell commands; hides its launcher icon | ✅ |
| APK 32 | `31c1ae3e642515ca` | Ch Covidcommercialsurvaillence | abuses accessibility service; uses the camera; tracks location; loads code at runtime; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 33 | `a84626484f812c1b` | Ch Covidcommercialsurvaillence | loads code at runtime | ✅ |
| APK 34 | `bc466506e3f184c4` | Ch Covidcommercialsurvaillence | abuses accessibility service; requests device-admin rights; records audio; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 35 | `ca04b5d781ab64ae` | Ch Covidcommercialsurvaillence | abuses accessibility service; requests device-admin rights; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; installs other packages; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 36 | `d738fd0844dcfa47` | Ch Covidcommercialsurvaillence | loads code at runtime | ✅ |
| APK 37 | `642da73bc4c78004` | Comebot | requests device-admin rights; interacts with the lock screen; hides its launcher icon | ✅ |
| APK 38 | `7c39c96688b3d95e` | Comebot | requests device-admin rights; interacts with the lock screen; hides its launcher icon | ✅ |
| APK 39 | `0ddee377b166a4a0` | Cometbot | requests device-admin rights; interacts with the lock screen; hides its launcher icon | ✅ |
| APK 40 | `ac1c1b3bc87957ef` | Cometbot | abuses accessibility service; reads the clipboard; reads device identifiers; enumerates installed apps; installs other packages; executes shell commands; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 41 | `65a92baefd41eb8c` | Cookiestealer | hides its launcher icon | — |
| APK 42 | `c907d74ace51cec7` | Cookiestealer | executes shell commands; hides its launcher icon | ✅ |
| APK 43 | `f84a43b008a25ba2` | Cookiestealer | hides its launcher icon | — |
| APK 44 | `0364d434b6291ba6` | Cosmosrat | abuses accessibility service; requests device-admin rights; sends SMS; reads notifications; captures the screen; records audio; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; attempts root; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 45 | `3e188f0b2be01c80` | Cosmosrat | abuses accessibility service; requests device-admin rights; sends SMS; reads notifications; captures the screen; records audio; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; attempts root; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 46 | `cdd6ae032bd9e249` | Cosmosrat | abuses accessibility service; requests device-admin rights; sends SMS; reads notifications; captures the screen; records audio; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; attempts root; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 47 | `f48cb8a945f94c76` | Covid Spymax | abuses accessibility service; uses the camera; tracks location; loads code at runtime; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 48 | `3288a6cb81bc3e92` | Covid Spyphone | abuses accessibility service; requests device-admin rights; reads SMS; reads notifications; records audio; uses the camera; tracks location; reads call logs; interacts with the lock screen; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 49 | `5815a29e5fc06284` | Covidahmyth | abuses accessibility service; sends SMS; reads SMS; records audio; uses the camera; tracks location; reads call logs; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 50 | `766e5ecf6b1d86ab` | Covidiranspyware | abuses accessibility service; captures the screen; tracks location; reads contacts; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands | ✅ |
| APK 51 | `4f2b73a6f2a7816e` | Covidprojectspy | abuses accessibility service; sends SMS; reads notifications; captures the screen; records audio; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 52 | `2d84a8bbd77aee84` | Covidsmsstealer | sends SMS; reads SMS; reads device identifiers; enumerates installed apps; executes shell commands | ✅ |
| APK 53 | `4271184bc33ee967` | Covidsmsstealer | sends SMS; reads SMS; reads device identifiers; enumerates installed apps; executes shell commands | ✅ |
| APK 54 | `51a4472a506795e3` | Covidsmsstealer | sends SMS; reads SMS; reads device identifiers; enumerates installed apps; executes shell commands | ✅ |
| APK 55 | `a81c5c3da9d41069` | Covidsmsstealer | abuses accessibility service; sends SMS; reads SMS; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands | ✅ |
| APK 56 | `660159f431b5f8ec` | Covidspynote | loads code at runtime | ✅ |
| APK 57 | `0faf0bae114f3e5c` | Dark Caracal † | abuses accessibility service; sends SMS; reads SMS; records audio; uses the camera; tracks location; reads device identifiers; enumerates installed apps; installs other packages; hides its launcher icon | ✅ |
| APK 58 | `20fd6d2c4058ff01` | Dark Caracal † | sends SMS; reads SMS; records audio; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; executes shell commands | — |
| APK 59 | `4ef6007037d858b8` | Dark Caracal † | abuses accessibility service; sends SMS; reads SMS; captures the screen; records audio; uses the camera; tracks location; reads device identifiers; enumerates installed apps; executes shell commands | — |
| APK 60 | `c034a300ce281c8e` | Dark Caracal † | abuses accessibility service; sends SMS; reads SMS; records audio; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; executes shell commands; injects JavaScript into WebViews | — |
| APK 61 | `df4097c6130fc1fa` | Dark Caracal † | sends SMS; reads SMS; captures the screen; records audio; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; executes shell commands; starts itself at boot; injects JavaScript into WebViews | — |
| APK 62 | `21f326eef6fda2c5` | Domestickitten † | abuses accessibility service; reads SMS; records audio; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; installs other packages; loads code at runtime; executes shell commands; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 63 | `34be434996b9bc19` | Domestickitten † | abuses accessibility service; reads SMS; records audio; uses the camera; tracks location; reads the clipboard; reads device identifiers; installs other packages; starts itself at boot | ✅ |
| APK 64 | `fbd0afe5bd3d0d61` | Domestickitten † | abuses accessibility service; reads SMS; captures the screen; records audio; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; installs other packages; loads code at runtime; starts itself at boot | ✅ |
| APK 65 | `51b9d09d57365fa4` | Donot | abuses accessibility service; sends SMS; reads SMS; records audio; tracks location; interacts with the lock screen; reads device identifiers; hides its launcher icon; starts itself at boot | ✅ |
| APK 66 | `abdef021da3fcb80` | Donot | abuses accessibility service; sends SMS; reads SMS; records audio; tracks location; interacts with the lock screen; reads device identifiers; hides its launcher icon; starts itself at boot | ✅ |
| APK 67 | `4139bc61833f6136` | Donotfirestarter | abuses accessibility service; requests device-admin rights; sends SMS; reads SMS; reads notifications; captures the screen; records audio; uses the camera; tracks location; reads call logs; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; executes shell commands; hides its launcher icon | — |
| APK 68 | `705313f75d904853` | Donotfirestarter | abuses accessibility service; sends SMS; reads SMS; records audio; tracks location; interacts with the lock screen; reads device identifiers; hides its launcher icon; starts itself at boot | ✅ |
| APK 69 | `0f5f1409b1ebbee4` | Exodus | abuses accessibility service; requests device-admin rights; reads SMS; tracks location; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon | ✅ |
| APK 70 | `26fef238028ee4b5` | Exodus | abuses accessibility service; requests device-admin rights; reads SMS; tracks location; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon | ✅ |
| APK 71 | `4f6146956b50ae3a` | Exodus | abuses accessibility service; requests device-admin rights; reads SMS; tracks location; reads device identifiers; loads code at runtime; executes shell commands | ✅ |
| APK 72 | `0e8805b683bc0fd8` | Facebookcredsteal | abuses accessibility service; reads notifications; captures the screen; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 73 | `263b0851156f7d77` | Facebookcredsteal | abuses accessibility service; captures the screen; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; injects JavaScript into WebViews | — |
| APK 74 | `4815b99ea04a7435` | Facebookcredsteal | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 75 | `0ed449f32ab9f2c8` | Facestealer | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 76 | `269227c4c4770e10` | Finspy † | reads SMS; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | — |
| APK 77 | `af6e7dbcc834582c` | Finspy † | reads SMS; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | — |
| APK 78 | `ff8aaf49f4377e6e` | Finspy † | abuses accessibility service; requests device-admin rights; reads SMS; captures the screen; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 79 | `df6e86d804af7084` | Gravityrat | abuses accessibility service; reads SMS; uses the camera; tracks location; reads call logs; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 80 | `0fa384198ae9550e` | Henbox † | interacts with the lock screen; reads device identifiers | — |
| APK 81 | `16bb6ff97999b838` | Henbox † | abuses accessibility service; reads SMS; records audio; uses the camera; tracks location; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon | — |
| APK 82 | `446734590904c5c4` | Henbox † | abuses accessibility service; reads SMS; records audio; uses the camera; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon | — |
| APK 83 | `e835e4907c9ff07a` | Henbox † | abuses accessibility service; reads SMS; records audio; uses the camera; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon | — |
| APK 84 | `ea0786bfe145d8c7` | Henbox † | abuses accessibility service; reads SMS; records audio; uses the camera; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon | — |
| APK 85 | `3b40b5081c2326f7` | Herorat | requests device-admin rights; reads notifications; records audio; uses the camera; reads the clipboard | — |
| APK 86 | `92edbf20549bad64` | Herorat | records audio; uses the camera; reads the clipboard | — |
| APK 87 | `a002fca557e33559` | Herorat | records audio; uses the camera; reads the clipboard | — |
| APK 88 | `9cfea36afbc687f9` | Impersonatekoreanpolice | abuses accessibility service; requests device-admin rights; sends SMS; reads SMS; captures the screen; records audio; uses the camera; tracks location; reads contacts; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; loads code at runtime; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 89 | `6903e41347af87f4` | Infostealer | reads SMS; tracks location; reads the clipboard; reads device identifiers; starts itself at boot | ✅ |
| APK 90 | `9c71f5ad54bc05c6` | Infostealer | reads SMS; tracks location; reads the clipboard; reads device identifiers; starts itself at boot | ✅ |
| APK 91 | `b301c4b060dadf88` | Infostealer | reads SMS; tracks location; reads the clipboard; reads device identifiers; starts itself at boot | ✅ |
| APK 92 | `4ce92da8928a8d1d` | Jobrat | abuses accessibility service; sends SMS; reads SMS; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | — |
| APK 93 | `7bef7a2a6ba1b2ac` | Jobrat | abuses accessibility service; reads SMS; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | — |
| APK 94 | `c015292aab1d41ac` | Kevdroid | abuses accessibility service; reads SMS; records audio; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 95 | `f33aedfe5ebc918f` | Kevdroid | abuses accessibility service; reads SMS; records audio; tracks location; reads device identifiers; hides its launcher icon; starts itself at boot | ✅ |
| APK 96 | `3a9f25b2ba38974b` | Lipizzan † | abuses accessibility service; reads SMS; tracks location; reads device identifiers; loads code at runtime | ✅ |
| APK 97 | `5d6a8c9c335edaf0` | Lipizzan † | abuses accessibility service; reads SMS; tracks location; reads device identifiers; loads code at runtime | ✅ |
| APK 98 | `99282aa2d17a341d` | Lipizzan † | abuses accessibility service; reads SMS; tracks location; reads device identifiers; loads code at runtime | ✅ |
| APK 99 | `ed4f693ea491ab0c` | Lipizzan † | reads SMS; tracks location; reads device identifiers; loads code at runtime | ✅ |
| APK 100 | `fe121da2a53632ba` | Lipizzan † | loads code at runtime | ✅ |
| APK 101 | `9a0f72cdc9a2846d` | Lodarat | abuses accessibility service; sends SMS; reads SMS; records audio; uses the camera; tracks location; reads call logs; reads device identifiers; installs other packages; executes shell commands; hides its launcher icon | ✅ |
| APK 102 | `c39fc85c03b20e88` | Lodarat | abuses accessibility service; sends SMS; reads SMS; records audio; uses the camera; tracks location; reads call logs; reads device identifiers; installs other packages; executes shell commands; hides its launcher icon | ✅ |
| APK 103 | `097ba092ecb90bfe` | Mandrake | hides its launcher icon; injects JavaScript into WebViews | — |
| APK 104 | `1437bd4e45ea57cb` | Mandrake | tracks location; reads the clipboard; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 105 | `ECAC763FEFF38144` | Monitormirror | abuses accessibility service; requests device-admin rights; sends SMS; reads notifications; captures the screen; records audio; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; executes shell commands; hides its launcher icon | — |
| APK 106 | `0a2df7bf56192efb` | Monokle | abuses accessibility service; requests device-admin rights; reads SMS; reads notifications; captures the screen; records audio; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands; hides its launcher icon | — |
| APK 107 | `695d11c512a40a65` | Monokle | abuses accessibility service; requests device-admin rights; reads SMS; reads notifications; captures the screen; records audio; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands; hides its launcher icon | — |
| APK 108 | `64ebe9b975de022b` | Motiondetection | tracks location; interacts with the lock screen; reads device identifiers; installs other packages | ✅ |
| APK 109 | `e089ade5ea97a595` | Motiondetection | uses the camera; tracks location; reads device identifiers; installs other packages | ✅ |
| APK 110 | `f57308a3d0a09d0d` | Motiondetection | tracks location; interacts with the lock screen; reads device identifiers; installs other packages | ✅ |
| APK 111 | `f847b80ab00228a2` | Motiondetection | tracks location; interacts with the lock screen; reads device identifiers; installs other packages | ✅ |
| APK 112 | `4bed89b58c2ecf34` | Ownme | abuses accessibility service; uses the camera; tracks location; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 113 | `4d665e6be8549ccc` | Phishingspyware † | abuses accessibility service; sends SMS; reads SMS; reads notifications; records audio; uses the camera; reads the clipboard; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 114 | `8c9d28c07e7edeeb` | Phishingspyware † | abuses accessibility service; sends SMS; reads SMS; reads notifications; records audio; uses the camera; reads the clipboard; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 115 | `946fb41d4bfb670a` | Phishingspyware † | abuses accessibility service; sends SMS; reads SMS; reads notifications; records audio; uses the camera; reads the clipboard; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 116 | `9b232a668091c0e6` | Phishingspyware † | abuses accessibility service; sends SMS; reads SMS; reads notifications; records audio; uses the camera; reads the clipboard; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 117 | `a96cc051412d6cb5` | Phishingspyware † | abuses accessibility service; sends SMS; reads SMS; reads notifications; records audio; uses the camera; reads the clipboard; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 118 | `badd1d58319c687e` | Phishingspyware † | abuses accessibility service; sends SMS; reads SMS; reads notifications; records audio; uses the camera; reads the clipboard; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 119 | `eebd37855b985c86` | Phonespy | abuses accessibility service; sends SMS; reads SMS; captures the screen; records audio; uses the camera; tracks location; reads call logs; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 120 | `28e0d555e4fa12a6` | Photoeditor | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 121 | `cf661506978f088f` | Premiumratesms | abuses accessibility service; sends SMS; tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 122 | `37c94b09b98f3caf` | Projectspy | abuses accessibility service; sends SMS; reads notifications; captures the screen; records audio; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 123 | `4ae3654b7ed172b0` | Rampantkitten | abuses accessibility service; sends SMS; reads SMS; captures the screen; records audio; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 124 | `599db33d534d1e98` | Ratpropagation | loads code at runtime | ✅ |
| APK 125 | `a4f09ccb185d73df` | Scarletmimic | requests device-admin rights; sends SMS; reads SMS; records audio; uses the camera; enumerates installed apps; executes shell commands; hides its launcher icon | ✅ |
| APK 126 | `b5fb0fb9488e1b8a` | Scarletmimic | requests device-admin rights; sends SMS; reads SMS; records audio; uses the camera; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon | ✅ |
| APK 127 | `5988e860f982f0cc` | Selfieadware | abuses accessibility service; captures the screen; records audio; uses the camera; tracks location; reads contacts; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 128 | `2a9234bd53efff83` | Sextortionistspyware | loads code at runtime | ✅ |
| APK 129 | `a515e13e375b6f2b` | Sextortionistspyware | abuses accessibility service; reads SMS; captures the screen; tracks location; reads contacts; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 130 | `91fa0d2414e029c0` | Skygofree † | abuses accessibility service; requests device-admin rights; reads SMS; records audio; tracks location; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | — |
| APK 131 | `9722d16ec5d19edc` | Skygofree † | abuses accessibility service; requests device-admin rights; reads SMS; reads notifications; records audio; uses the camera; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; loads code at runtime; executes shell commands; hides its launcher icon; starts itself at boot | — |
| APK 132 | `accd05c00951ef56` | Skygofree † | abuses accessibility service; reads SMS; records audio; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 133 | `bf20c17881ff3c4b` | Skygofree † | abuses accessibility service; requests device-admin rights; reads SMS; reads notifications; records audio; uses the camera; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; loads code at runtime; executes shell commands; hides its launcher icon; starts itself at boot | — |
| APK 134 | `e6aba7629608a525` | Skygofree † | abuses accessibility service; requests device-admin rights; reads SMS; reads notifications; records audio; uses the camera; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 135 | `a38e8d70855412b7` | Spyuyghur | requests device-admin rights; sends SMS; reads SMS; records audio; uses the camera; enumerates installed apps; executes shell commands; hides its launcher icon | ✅ |
| APK 136 | `01b1e860b880e4ba` | Stalkerapps | abuses accessibility service; interacts with the lock screen; installs other packages; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 137 | `2ab1fcd5e165f195` | Stalkerapps | abuses accessibility service; interacts with the lock screen; installs other packages; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 138 | `ce9e200a22f10c8d` | Stalkerapps | abuses accessibility service; interacts with the lock screen; installs other packages; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 139 | `310dd7c5ca5dcbc5` | Stalkerware | abuses accessibility service; requests device-admin rights; sends SMS; reads SMS; reads notifications; captures the screen; records audio; tracks location; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; starts itself at boot | — |
| APK 140 | `687056ee6576f3f8` | Stalkerware | abuses accessibility service; requests device-admin rights; reads SMS; reads notifications; captures the screen; records audio; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; installs other packages; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 141 | `71b63d2c839c765f` | Starcruft | abuses accessibility service; reads SMS; tracks location; reads device identifiers; executes shell commands; hides its launcher icon | ✅ |
| APK 142 | `c9fb6f127ca18a3c` | Starcruft | abuses accessibility service; reads SMS; tracks location; reads device identifiers; executes shell commands; hides its launcher icon | ✅ |
| APK 143 | `745fdbf7c78d971e` | Stealjob | abuses accessibility service; reads SMS; reads notifications; records audio; tracks location; interacts with the lock screen; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 144 | `980e02eca1d0fc68` | Stealjob | abuses accessibility service; sends SMS; reads SMS; records audio; tracks location; reads device identifiers; hides its launcher icon; starts itself at boot | ✅ |
| APK 145 | `d86e540090342256` | Stealjob | abuses accessibility service; sends SMS; reads SMS; records audio; tracks location; reads device identifiers; hides its launcher icon; starts itself at boot | ✅ |
| APK 146 | `3a64e83078fb1a81` | Stealthmango | requests device-admin rights; reads SMS; interacts with the lock screen; reads device identifiers; hides its launcher icon | — |
| APK 147 | `b7a738a1eea9c420` | Stealthmango | requests device-admin rights; reads SMS; interacts with the lock screen; reads device identifiers; hides its launcher icon | — |
| APK 148 | `b9be1d2edf044b3c` | Stealthmango | abuses accessibility service; requests device-admin rights; sends SMS; reads SMS; tracks location; reads device identifiers; executes shell commands; hides its launcher icon | — |
| APK 149 | `360bc8ff1645a67a` | Strongpity † | abuses accessibility service; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 150 | `a7213981f02648a9` | Strongpity † | abuses accessibility service; uses the camera; tracks location; reads device identifiers; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 151 | `d9d34d6627ae3150` | Strongpity † | tracks location; reads device identifiers | ✅ |
| APK 152 | `5e176f2514481137` | Tanglebot | uses the camera; tracks location; interacts with the lock screen; reads device identifiers; installs other packages; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 153 | `1eb2f6ceff2c532f` | Targetedsurveillance | abuses accessibility service; sends SMS; reads SMS; records audio; tracks location; reads device identifiers; hides its launcher icon; starts itself at boot | ✅ |
| APK 154 | `698d243a5c5228bc` | Targetedsurveillance | abuses accessibility service; sends SMS; reads SMS; captures the screen; records audio; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 155 | `783a4a613fb99a18` | Targetedsurveillance | abuses accessibility service; sends SMS; reads SMS; captures the screen; records audio; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 156 | `e8c58ef7416592ff` | Targetisrael | abuses accessibility service; requests device-admin rights; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; installs other packages; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 157 | `1514376339e4a0b4` | Targetpakistan | abuses accessibility service; reads SMS; records audio; tracks location; reads contacts; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 158 | `b37cef0235c59ea2` | Targetpakistan | abuses accessibility service; records audio; uses the camera; tracks location; reads contacts; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; injects JavaScript into WebViews | — |
| APK 159 | `29ad37ab4e5e78f3` | Targetsmiddleeast | abuses accessibility service; reads SMS; reads notifications; captures the screen; records audio; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; installs other packages; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 160 | `2a37ab6e3ba450fd` | Targetsmiddleeast | abuses accessibility service; reads SMS; reads notifications; captures the screen; records audio; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; installs other packages; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 161 | `e88867956017bbe5` | Thiefbot | abuses accessibility service; sends SMS; reads SMS; tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 162 | `8a847b0f466b3174` | Threatsfromiran | abuses accessibility service; sends SMS; reads SMS; reads notifications; captures the screen; records audio; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands; starts itself at boot | — |
| APK 163 | `0ae4b1fae2c902c7` | Tianspy | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; injects JavaScript into WebViews | ✅ |
| APK 164 | `924a8b1d7396a7e2` | Tianspy | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; injects JavaScript into WebViews | ✅ |
| APK 165 | `cf8e1c24065c6af0` | Tianspy | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; injects JavaScript into WebViews | ✅ |
| APK 166 | `9fed52ee7312e217` | Tiktokspyware | abuses accessibility service; sends SMS; reads SMS; records audio; uses the camera; tracks location; reads call logs; reads device identifiers; installs other packages; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 167 | `00713bbc66b7b46f` | Timpdoor | abuses accessibility service; tracks location; reads device identifiers; hides its launcher icon; starts itself at boot | — |
| APK 168 | `59f5ac45de6f28bf` | Timpdoor | abuses accessibility service; tracks location; reads device identifiers; hides its launcher icon; starts itself at boot | — |
| APK 169 | `7c216eafefbc46c4` | Timpdoor | abuses accessibility service; tracks location; reads device identifiers; hides its launcher icon; starts itself at boot | — |
| APK 170 | `61ed377e85d386a8` | Triout | reads SMS; records audio; uses the camera; tracks location; reads call logs; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 171 | `03122ade63717539` | Tvremote | tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 172 | `1c0c7f7f48657619` | Tvremote | tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 173 | `cdf792f1ef66d379` | Unofficialtelegram | reads SMS; records audio; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 174 | `19ea9f3533d482b1` | Venus | no high-signal capability markers | — |
| APK 175 | `89AB73D4AAF41CBC` | Welcomechat | reads SMS; records audio; tracks location; reads call logs; hides its launcher icon; starts itself at boot | ✅ |
| APK 176 | `C60D7134B05B34AF` | Welcomechat | abuses accessibility service; reads SMS; records audio; tracks location; reads call logs; interacts with the lock screen; reads device identifiers; executes shell commands; starts itself at boot | ✅ |
| APK 177 | `C755D37D6692C650` | Welcomechat | requests device-admin rights; reads SMS; records audio; tracks location; reads call logs; hides its launcher icon; starts itself at boot | ✅ |
| APK 178 | `dbe9bdd11300ea90` | Whatsappmessagesender | abuses accessibility service; interacts with the lock screen | ✅ |
| APK 179 | `61dfaa65fb3e148e` | Wolfrat | abuses accessibility service; requests device-admin rights; sends SMS; reads SMS; captures the screen; records audio; uses the camera; tracks location; reads call logs; interacts with the lock screen; reads device identifiers; installs other packages; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 180 | `9845316fa32b13d0` | Wolfrat | abuses accessibility service; requests device-admin rights; sends SMS; reads SMS; reads notifications; captures the screen; records audio; uses the camera; tracks location; reads call logs; interacts with the lock screen; reads device identifiers; installs other packages; loads code at runtime; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 181 | `e39505e65aec6835` | Xeno | uses the camera; reads device identifiers; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 182 | `4b4b8078717890de` | Xerxes | loads code at runtime | ✅ |
| APK 183 | `117e1331306fec02` | Xploitspy | abuses accessibility service; sends SMS; reads SMS; reads notifications; captures the screen; records audio; uses the camera; tracks location; reads call logs; reads the clipboard; interacts with the lock screen; enumerates installed apps; loads code at runtime | — |
| APK 184 | `4593635ba742e49a` | Zazdi | reads SMS; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; installs other packages; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 185 | `aba17776b98b8660` | Zazdi | abuses accessibility service; reads SMS; uses the camera; tracks location; reads call logs; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 186 | `041b4d2280cae972` | Zoopark † | abuses accessibility service; reads SMS; uses the camera; reads call logs; reads device identifiers | ✅ |
| APK 187 | `0601fc10951b780e` | Zoopark † | abuses accessibility service | ✅ |
| APK 188 | `141b76bcd7a6ae41` | Zoopark † | abuses accessibility service | ✅ |
| APK 189 | `adc712518e21d182` | Zoopark † | abuses accessibility service; requests device-admin rights; reads SMS; records audio; uses the camera; reads call logs; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; attempts root; executes shell commands; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 190 | `f7fe4e299599a60a` | Zoopark † | abuses accessibility service; requests device-admin rights; reads SMS; records audio; tracks location; reads device identifiers; hides its launcher icon | ✅ |

### Spyware / surveillance — family notes

- **Androrat** — Open-source remote administration tool, freely available and heavily reused as a base for other RATs.
- **Dark Caracal** — State-linked surveillance campaign attributed to Lebanese GDGS, delivered mainly through trojanised chat apps.
- **Domestickitten** — Iranian-linked surveillance campaign against domestic dissidents, distributed as news and utility apps.
- **Finspy** — FinFisher/FinSpy - commercial 'lawful intercept' surveillance sold to governments. Records calls, messages, location and ambient audio.
- **Henbox** — Espionage implant targeting the Uyghur community, often masquerading as Android system or VPN packages.
- **Lipizzan** — Targeted spyware family identified by Google, linked to a cyber-arms vendor. Multi-stage: a benign-looking loader fetches the spy payload.
- **Phishingspyware** — Credential-phishing apps bundled with surveillance capability.
- **Skygofree** — Full surveillance implant - location-based audio recording, camera, message theft. Linked to an Italian lawful-intercept vendor.
- **Strongpity** — APT implant delivered through trojanised legitimate installers and watering-hole sites.
- **Zoopark** — Multi-generation surveillance implant used against Middle Eastern targets. Later versions steal keystrokes and messenger databases.

---

## Banking trojans

*163 samples · 124 installable on x86_64*

| # | Sample ID | Family | What it does | x86 |
|---|---|---|---|---|
| APK 191 | `cf84ecca15a7878b` | 2Fabypass | abuses accessibility service; reads notifications; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers | ✅ |
| APK 192 | `126547985987c3ec` | 2Fastealer † | abuses accessibility service; reads notifications; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 193 | `3d955b203921ccb2` | 2Fastealer † | abuses accessibility service; reads notifications; tracks location; reads device identifiers | ✅ |
| APK 194 | `9501ca777fcfcf72` | 2Fastealer † | abuses accessibility service; reads notifications; tracks location; reads device identifiers | ✅ |
| APK 195 | `dbfab6e6fe3c2af3` | 2Fastealer † | abuses accessibility service; reads notifications; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers | ✅ |
| APK 196 | `2ec3f9fbdde82e3d` | Anubis † | abuses accessibility service; tracks location; reads device identifiers; enumerates installed apps; executes shell commands | ✅ |
| APK 197 | `390d4e5227d7a68f` | Anubis † | abuses accessibility service; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 198 | `5a6f9ac189dc65da` | Anubis † | abuses accessibility service; tracks location; reads device identifiers; enumerates installed apps; executes shell commands | ✅ |
| APK 199 | `8c4fc81830ab81b2` | Anubis † | abuses accessibility service; tracks location; reads device identifiers; enumerates installed apps; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 200 | `b4bd65520d764bea` | Anubis † | no high-signal capability markers | ✅ |
| APK 201 | `c3177d9201c4a177` | Anubis † | tracks location; enumerates installed apps; loads code at runtime; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 202 | `c38c675a4342052a` | Anubis † | abuses accessibility service; requests device-admin rights; reads SMS; captures the screen; records audio; interacts with the lock screen; loads code at runtime; hides its launcher icon | ✅ |
| APK 203 | `d4be1208d35bc8ba` | Anubis † | loads code at runtime | ✅ |
| APK 204 | `d936dad9349ebe2d` | Anubis † | loads code at runtime | ✅ |
| APK 205 | `ec6da1c8e6149486` | Anubis † | abuses accessibility service; tracks location; reads device identifiers; enumerates installed apps; executes shell commands | ✅ |
| APK 206 | `7ce3d3aa76710a4d` | Anubisdownloaders | abuses accessibility service; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands | ✅ |
| APK 207 | `9fc2e5d32b4a4e28` | Anubisdownloaders | tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 208 | `30b0b3b0d4733f3b` | Anubisdropper | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 209 | `c43f9a6bda4b5301` | Anubisdropper | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 210 | `cda1ab5a5513eb43` | Anubisdropper | abuses accessibility service; requests device-admin rights; reads SMS; captures the screen; records audio; interacts with the lock screen; loads code at runtime; hides its launcher icon | ✅ |
| APK 211 | `451194f0d9b902b6` | Anubisnew | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands; hides its launcher icon | ✅ |
| APK 212 | `50dd84bb63e99485` | Bankbot | abuses accessibility service; requests device-admin rights; reads SMS; captures the screen; records audio; interacts with the lock screen; loads code at runtime; hides its launcher icon | ✅ |
| APK 213 | `78913b80d9970c43` | Bankbot | abuses accessibility service; requests device-admin rights; reads SMS; captures the screen; records audio; interacts with the lock screen; loads code at runtime; hides its launcher icon | ✅ |
| APK 214 | `ce448fb2d1575f3a` | Banker | loads code at runtime | ✅ |
| APK 215 | `d5577c5f181d5496` | Banker | abuses accessibility service; requests device-admin rights; reads SMS; captures the screen; records audio; interacts with the lock screen; loads code at runtime; hides its launcher icon | ✅ |
| APK 216 | `e491d383e9f89ba7` | Banker | loads code at runtime; executes shell commands | ✅ |
| APK 217 | `0d00206b8e9814ec` | Bankerdropper | records audio; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands | ✅ |
| APK 218 | `57f75ad95573f857` | Bankerspanish | abuses accessibility service; sends SMS; reads SMS; captures the screen; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 219 | `92624244ee483456` | Bankerspanish | abuses accessibility service; sends SMS; reads SMS; captures the screen; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 220 | `f7793d6e66757aaf` | Bankerspanish | abuses accessibility service; sends SMS; reads SMS; captures the screen; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 221 | `776ee4a3fb3ec604` | Bankerspanishtargets | reads SMS; tracks location; reads the clipboard; reads device identifiers; hides its launcher icon | ✅ |
| APK 222 | `de40fad921c5238e` | Bankerspanishtargets | reads SMS; tracks location; reads the clipboard; reads device identifiers; hides its launcher icon | ✅ |
| APK 223 | `a2a1622425ca1bb2` | Bankerspyware | abuses accessibility service; sends SMS; reads SMS; captures the screen; records audio; uses the camera; tracks location; reads contacts; reads call logs; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; attempts root; executes shell commands | ✅ |
| APK 224 | `b7b6ae08971e1112` | Bankertrojan | no high-signal capability markers | ✅ |
| APK 225 | `e0eb732a66de240f` | Bankertrojan | abuses accessibility service; tracks location; reads device identifiers | — |
| APK 226 | `94859f82f5c28ad0` | Banking | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; installs other packages; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 227 | `d9f7b42cace711da` | Banking | interacts with the lock screen; reads device identifiers; loads code at runtime | ✅ |
| APK 228 | `924f353957c8c786` | Bianlian | uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 229 | `981c18b7fe8f0e47` | Bianlian | interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 230 | `5bc922612ef826f9` | Blackloan | sends SMS; reads SMS; tracks location; reads device identifiers | ✅ |
| APK 231 | `a13b3a0e161d0bf9` | Blackloan | abuses accessibility service; sends SMS; reads SMS; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers | ✅ |
| APK 232 | `ef3619529b507c53` | Blackloan | sends SMS; reads SMS; tracks location; reads device identifiers | ✅ |
| APK 233 | `36cd2ea94bcf9f9a` | Blackrock † | loads code at runtime | ✅ |
| APK 234 | `aef6feeb7fd1af99` | Blackrock † | loads code at runtime | ✅ |
| APK 235 | `d576f944e1ad344f` | Blackrock † | loads code at runtime | ✅ |
| APK 236 | `220ec1e3effb6f4a` | Brata † | abuses accessibility service; requests device-admin rights; sends SMS; reads SMS; captures the screen; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon | ✅ |
| APK 237 | `2dfdce36a367b89b` | Brata † | abuses accessibility service; sends SMS; reads SMS; captures the screen; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; executes shell commands | ✅ |
| APK 238 | `058de750a4a24021` | Brazilianbanker | abuses accessibility service; sends SMS; reads SMS; captures the screen; uses the camera; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon | ✅ |
| APK 239 | `706ac516bec70f5f` | Brazking | abuses accessibility service | ✅ |
| APK 240 | `991741cb454a3188` | Brazking | abuses accessibility service | ✅ |
| APK 241 | `0f3c4594f761570c` | Cerberus † | loads code at runtime | ✅ |
| APK 242 | `0f4733a3a188ca0d` | Cerberus † | abuses accessibility service; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; hides its launcher icon; starts itself at boot | ✅ |
| APK 243 | `2e73cd5a5324c972` | Cerberus † | loads code at runtime; executes shell commands | ✅ |
| APK 244 | `45f5fa9427331e6a` | Cerberus † | sends SMS; reads device identifiers; loads code at runtime; executes shell commands | ✅ |
| APK 245 | `477b37aa15058e1a` | Cerberus † | abuses accessibility service; tracks location; reads the clipboard; reads device identifiers; enumerates installed apps; loads code at runtime; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 246 | `53b5f39fb9e88576` | Cerberus † | abuses accessibility service; tracks location; reads the clipboard; reads device identifiers; enumerates installed apps; loads code at runtime; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 247 | `6ac7e7ed83b4b57c` | Cerberus † | no high-signal capability markers | ✅ |
| APK 248 | `8a3b7815fd4872a2` | Cerberus † | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers | — |
| APK 249 | `ffa5ac3460998e7b` | Cerberus † | no high-signal capability markers | ✅ |
| APK 250 | `2C522F3527DEF8AC` | Ch Covidcerberus | abuses accessibility service; requests device-admin rights; reads SMS; captures the screen; records audio; interacts with the lock screen; loads code at runtime; hides its launcher icon | ✅ |
| APK 251 | `3382348F9618058D` | Ch Covidcerberus | tracks location; interacts with the lock screen; loads code at runtime | ✅ |
| APK 252 | `872EBBA0DFE0A28D` | Ch Covidcerberus | tracks location; interacts with the lock screen; loads code at runtime | ✅ |
| APK 253 | `7309233690597a27` | Chalienbot | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; installs other packages; loads code at runtime; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 254 | `edf6e30edf71c4fb` | Chalienbot | tracks location; reads device identifiers; installs other packages; executes shell commands | — |
| APK 255 | `3df2efc0a0d3d96d` | Chcabassouss | uses the camera; interacts with the lock screen; executes shell commands | — |
| APK 256 | `43c25bee994bf0d8` | Chcabassouss | uses the camera; interacts with the lock screen; executes shell commands | — |
| APK 257 | `7d0dea947abf3874` | Chcabassouss | uses the camera; interacts with the lock screen; executes shell commands | — |
| APK 258 | `1a2a4044cf18eed5` | Chflubot | records audio; tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 259 | `74f88d5480aefe16` | Chflubot | uses the camera; reads the clipboard; interacts with the lock screen; loads code at runtime; executes shell commands | — |
| APK 260 | `cbcee88707cd523d` | Chflubot | reads contacts; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands | — |
| APK 261 | `849796248bfe2560` | Covid Ginp | loads code at runtime | ✅ |
| APK 262 | `2c522f3527def8ac` | Covidanubis | abuses accessibility service; requests device-admin rights; reads SMS; captures the screen; records audio; interacts with the lock screen; loads code at runtime; hides its launcher icon | ✅ |
| APK 263 | `343453ab84e5d94e` | Covidcerberus | tracks location; interacts with the lock screen; loads code at runtime | ✅ |
| APK 264 | `585b675829dcab9f` | Coybolt | abuses accessibility service; sends SMS; reads SMS; captures the screen; uses the camera; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon | ✅ |
| APK 265 | `bf20ad4fcc9fb691` | Coybolt | abuses accessibility service; sends SMS; reads SMS; captures the screen; uses the camera; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon | ✅ |
| APK 266 | `9d92ae9e4ca2544f` | Coybot | abuses accessibility service; sends SMS; reads SMS; captures the screen; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 267 | `46a6098e34744a61` | Cryptobanker | abuses accessibility service; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; installs other packages; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 268 | `a88a497b3ae6bb84` | Ermac | uses the camera; tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; attempts root; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 269 | `d070db0597d0e523` | Ermac | tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; installs other packages; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 270 | `7107AC3BCCD8DB27` | Eventbot † | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime | ✅ |
| APK 271 | `7F5D728119951839` | Eventbot † | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime | ✅ |
| APK 272 | `8A563B6AF3CF74C8` | Eventbot † | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime | ✅ |
| APK 273 | `F73F66B15791A42D` | Eventbot † | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime | ✅ |
| APK 274 | `79866c174dd80715` | Fake Bankers | tracks location; reads device identifiers; installs other packages | ✅ |
| APK 275 | `eba335956afad3b5` | Fake Bankers | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; hides its launcher icon | ✅ |
| APK 276 | `1a0a1b1ccae2b9fe` | Fakebank | abuses accessibility service; hides its launcher icon | ✅ |
| APK 277 | `56b68a9f0486fca4` | Fakebank | abuses accessibility service; hides its launcher icon | ✅ |
| APK 278 | `e81c3278f46f480e` | Faketrezor | abuses accessibility service; uses the camera; tracks location; reads the clipboard; reads device identifiers | ✅ |
| APK 279 | `f8c0f2d6cfd09c39` | Faketrezor | abuses accessibility service; uses the camera; tracks location; reads the clipboard; reads device identifiers | ✅ |
| APK 280 | `125a0b5013e3ef4b` | Flubot † | abuses accessibility service; uses the camera; tracks location; reads the clipboard; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon | ✅ |
| APK 281 | `431f87f9850dae7b` | Flubot † | reads the clipboard; interacts with the lock screen; enumerates installed apps; executes shell commands; starts itself at boot | — |
| APK 282 | `60fe45472b87bb26` | Flubot † | reads the clipboard; loads code at runtime | ✅ |
| APK 283 | `632c5f8dbf5a0fae` | Flubot † | uses the camera; interacts with the lock screen; executes shell commands | — |
| APK 284 | `6be155472cedc94d` | Flubot † | abuses accessibility service; captures the screen; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 285 | `b0989b77a305b7a5` | Flubotswiss | reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 286 | `b0cd0ffb967b2c33` | Flubotswiss | uses the camera; tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 287 | `152be211ecd21c8a` | Funkybot | loads code at runtime; executes shell commands | — |
| APK 288 | `b4f3b7850c4332bc` | Funkybot | loads code at runtime; executes shell commands | — |
| APK 289 | `1e13f46e3833e0a0` | Geost † | no high-signal capability markers | ✅ |
| APK 290 | `56ed2cbb764748b9` | Geost † | no high-signal capability markers | ✅ |
| APK 291 | `91c032d905a92a3d` | Geost † | no high-signal capability markers | ✅ |
| APK 292 | `2b2752bfe7b22db7` | Ghimob | abuses accessibility service; tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon | ✅ |
| APK 293 | `321432b9429ddf4e` | Ghimob | abuses accessibility service; tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon | ✅ |
| APK 294 | `df38039bb21d9ed1` | Ginp | loads code at runtime | ✅ |
| APK 295 | `a342a16082ea53d1` | Gplayed | requests device-admin rights; records audio; uses the camera; reads the clipboard | — |
| APK 296 | `6bdfb79f813448b7` | Gustuff | no high-signal capability markers | ✅ |
| APK 297 | `da815165a474d869` | Gustuff | no high-signal capability markers | ✅ |
| APK 298 | `6fc00493b869b5c3` | Hydra † | abuses accessibility service; captures the screen; tracks location; reads contacts; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands | — |
| APK 299 | `4108d51bd010fc4a` | Ilbrata | loads code at runtime | — |
| APK 300 | `6e53975e5014a170` | Ilbrata | abuses accessibility service; tracks location; reads device identifiers | ✅ |
| APK 301 | `f9f2b86885ab5251` | Ilbrata | abuses accessibility service; tracks location; reads device identifiers | ✅ |
| APK 302 | `19162b063503105f` | Malbus † | abuses accessibility service; records audio; uses the camera; tracks location; reads contacts; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; attempts root; executes shell commands; injects JavaScript into WebViews | — |
| APK 303 | `3252fbcee2d1aff7` | Malbus † | abuses accessibility service; records audio; uses the camera; tracks location; reads contacts; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; attempts root; executes shell commands; injects JavaScript into WebViews | — |
| APK 304 | `bed3e665d2b5fd53` | Malbus † | abuses accessibility service; records audio; uses the camera; tracks location; reads contacts; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; attempts root; executes shell commands; injects JavaScript into WebViews | — |
| APK 305 | `42331cf55ee2174a` | Medusacabassous | tracks location; reads the clipboard; interacts with the lock screen; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 306 | `fc56d0d18e90530c` | Medusacabassous | reads the clipboard; interacts with the lock screen; reads device identifiers; installs other packages; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 307 | `334f1efd0b347d54` | Mysterybot | requests device-admin rights; sends SMS; interacts with the lock screen; reads device identifiers; hides its launcher icon | ✅ |
| APK 308 | `51a9cd06be4b8f42` | Mysterybot | tracks location; reads device identifiers; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 309 | `62a09c4994f11ffd` | Mysterybot | requests device-admin rights; sends SMS; interacts with the lock screen; reads device identifiers; hides its launcher icon | ✅ |
| APK 310 | `7afa37ce6df79695` | Mysterybot | abuses accessibility service; sends SMS; reads SMS; interacts with the lock screen; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 311 | `ef767f1cce603e65` | Mysterybot | requests device-admin rights; reads device identifiers | ✅ |
| APK 312 | `f73ebc6f645926bf` | Oscorp | abuses accessibility service; requests device-admin rights; sends SMS; reads SMS; captures the screen; records audio; uses the camera; tracks location; reads device identifiers; enumerates installed apps; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 313 | `1349c3c6121a02cd` | Paypalstealer | abuses accessibility service; tracks location; reads device identifiers; enumerates installed apps | ✅ |
| APK 314 | `4a0219032dc6e0b9` | Paypalstealer | abuses accessibility service; tracks location; reads device identifiers; enumerates installed apps | ✅ |
| APK 315 | `bf531cb83c6d1c37` | Paypalstealer | abuses accessibility service; tracks location; reads device identifiers; enumerates installed apps | ✅ |
| APK 316 | `94f676d6748bffb8` | Pixstealer | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers | ✅ |
| APK 317 | `bb935f0b4650a3fd` | Pixstealer | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands | ✅ |
| APK 318 | `0497b6000a7a23e9` | Riltok † | abuses accessibility service; requests device-admin rights; sends SMS; reads SMS; reads notifications; reads the clipboard; reads device identifiers; executes shell commands; hides its launcher icon | — |
| APK 319 | `417fc112cd0610cc` | Riltok † | abuses accessibility service; requests device-admin rights; sends SMS; reads SMS; reads notifications; reads the clipboard; reads device identifiers; executes shell commands; hides its launcher icon | — |
| APK 320 | `54594edbe9055517` | Riltok † | abuses accessibility service; requests device-admin rights; sends SMS; reads SMS; reads notifications; reads the clipboard; reads device identifiers; executes shell commands; hides its launcher icon | — |
| APK 321 | `19c4be7d5d8bf759` | Roamingmantis † | no high-signal capability markers | — |
| APK 322 | `27ccdbbd88fc1ec2` | Roamingmantis † | no high-signal capability markers | — |
| APK 323 | `2e7ab3dbd38d71e4` | Roamingmantis † | abuses accessibility service; sends SMS; reads SMS; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 324 | `4cfeb0169a27990e` | Roamingmantis † | requests device-admin rights; loads code at runtime; hides its launcher icon; starts itself at boot | ✅ |
| APK 325 | `4e32493e6c87b0e2` | Roamingmantis † | requests device-admin rights; loads code at runtime; hides its launcher icon; starts itself at boot | ✅ |
| APK 326 | `527b5eebb6dbd3d0` | Roamingmantis † | no high-signal capability markers | — |
| APK 327 | `53fcfa9302b44510` | Roamingmantis † | abuses accessibility service; sends SMS; reads SMS; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 328 | `5b26501b0c8e282b` | Roamingmantis † | no high-signal capability markers | — |
| APK 329 | `5f6a6de0097e0d25` | Roamingmantis † | abuses accessibility service; sends SMS; reads SMS; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 330 | `74e34a83c3496e64` | Roamingmantis † | no high-signal capability markers | — |
| APK 331 | `b623da28673a1934` | Roamingmantis † | requests device-admin rights; loads code at runtime; hides its launcher icon; starts itself at boot | ✅ |
| APK 332 | `c65318aa58c9091b` | Roamingmantis † | requests device-admin rights; loads code at runtime; hides its launcher icon; starts itself at boot | ✅ |
| APK 333 | `cc2617d7d904986b` | Roamingmantis † | requests device-admin rights; loads code at runtime; hides its launcher icon; starts itself at boot | ✅ |
| APK 334 | `302af56b5507e291` | Sharkbot | abuses accessibility service; sends SMS; reads notifications; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 335 | `9fa1e4b615d69f04` | Sharkbot | tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 336 | `f7dfd4eb1b1c6ba3` | Sharkbot | abuses accessibility service; reads notifications; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 337 | `01b6f0220794476f` | Sova | abuses accessibility service; requests device-admin rights; sends SMS; reads notifications; reads the clipboard; interacts with the lock screen; enumerates installed apps; executes shell commands; hides its launcher icon; uses Telegram as a channel | ✅ |
| APK 338 | `03f51334546586d0` | Sova | tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; installs other packages; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 339 | `232d093de2029d29` | Targetedindianbanks | abuses accessibility service; sends SMS; reads SMS; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; starts itself at boot | ✅ |
| APK 340 | `112fc4be91ef529d` | Teabot † | captures the screen; records audio; uses the camera; tracks location; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 341 | `30ce352e03a87312` | Teabot † | records audio; uses the camera; reads the clipboard; interacts with the lock screen; enumerates installed apps; loads code at runtime; executes shell commands; starts itself at boot | — |
| APK 342 | `4642c7a56039a82d` | Teabot † | uses the camera; reads the clipboard; interacts with the lock screen; enumerates installed apps; loads code at runtime; executes shell commands; starts itself at boot | — |
| APK 343 | `c20c6cd13bd8b5cc` | Teabot † | records audio; loads code at runtime; executes shell commands; starts itself at boot | — |
| APK 344 | `05c0c1bb23cc0647` | Trickbot | abuses accessibility service; sends SMS; reads device identifiers; enumerates installed apps; starts itself at boot | ✅ |
| APK 345 | `5c749c9fce8c41bf` | Trickbot | abuses accessibility service; sends SMS; reads device identifiers; enumerates installed apps; starts itself at boot | ✅ |
| APK 346 | `eaf0524ba3214b35` | Ubel | abuses accessibility service; requests device-admin rights; sends SMS; captures the screen; records audio; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 347 | `8e83d178c1a3b9da` | Vultur | abuses accessibility service; requests device-admin rights; captures the screen; records audio; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon | — |
| APK 348 | `b1b5eacc4d1cd750` | Vultur | uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers | ✅ |
| APK 349 | `b58a7cc0c8cf529a` | Vultur | abuses accessibility service; requests device-admin rights; captures the screen; records audio; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon | — |
| APK 350 | `332e68d865009d62` | Xloader † | loads code at runtime; starts itself at boot | ✅ |
| APK 351 | `403401aa71df1830` | Xloader † | loads code at runtime; starts itself at boot | ✅ |
| APK 352 | `466dafa82a4460dc` | Xloader † | loads code at runtime; hides its launcher icon; starts itself at boot | ✅ |
| APK 353 | `a196666d4aaaa6ae` | Xloader † | loads code at runtime | ✅ |

### Banking trojans — family notes

- **2Fastealer** — Intercepts and forwards one-time passcodes, defeating SMS-based two-factor authentication.
- **Anubis** — Banking trojan with an unusual extra: a working ransomware module. Overlay theft, keylogging, screen recording and file encryption.
- **Blackrock** — Banking trojan derived from Xerxes/LokiBot, targeting a very wide list of financial, social and messaging apps.
- **Brata** — Originally a screen-recording RAT, later a banking trojan that factory-resets the device to cover its tracks after a fraudulent transfer.
- **Cerberus** — Banking trojan rented as a service. Draws fake login overlays on top of real banking apps and abuses the accessibility service to keylog and auto-grant its own permissions.
- **Eventbot** — Banking trojan targeting European financial and cryptocurrency apps, with an SMS-interception module for two-factor codes.
- **Flubot** — SMS worm and banking trojan. Spreads via fake parcel-delivery texts sent from each newly infected device's own contact list.
- **Geost** — Russian-language banking botnet, notable because operator OPSEC failures exposed its full infrastructure to researchers.
- **Hydra** — Banking trojan sold on underground forums, using accessibility abuse and Tor for command and control.
- **Malbus** — Trojan smuggled into a legitimate Korean transit app via a compromised developer account, linked to APT activity.
- **Riltok** — SMS-based banking trojan aimed at Russian financial apps, spread by smishing from infected devices.
- **Roamingmantis** — Smishing campaign that hijacks router DNS to redirect victims to banking phishing pages and drops a banking trojan.
- **Teabot** — Banking trojan (also called Anatsa) using accessibility to stream the victim's screen and perform on-device fraud.
- **Xloader** — Android spyware and banker distributed through DNS hijacking and fake system update pages.

---

## Adware / ad fraud

*83 samples · 52 installable on x86_64*

| # | Sample ID | Family | What it does | x86 |
|---|---|---|---|---|
| APK 354 | `230f66be98f30155` | Adfraud | abuses accessibility service; captures the screen; tracks location; reads contacts; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 355 | `381620b5fc7c3a2d` | Adfraud | tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 356 | `a26ce61f3137307a` | Adfraud | abuses accessibility service; tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 357 | `08a595d274c5988a` | Adultswine † | abuses accessibility service; tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 358 | `564313b6d07bc544` | Adultswine † | abuses accessibility service; tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 359 | `653e9fab85fda604` | Adultswine † | abuses accessibility service; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 360 | `952cccf1b4149110` | Adultswine † | abuses accessibility service; tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 361 | `d49b4359851e1bc4` | Adultswine † | abuses accessibility service; tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 362 | `2b93a1d6e570b483` | Adware | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 363 | `bd9ce9d57098c5ac` | Adware | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 364 | `3e60b0f540a13c32` | Adware Beauty | records audio; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 365 | `1250f1296c0e9211` | Adware1 | abuses accessibility service; tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 366 | `89234d91521b6869` | Adware1 | abuses accessibility service; tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 367 | `8b0f0d4685d3b20f` | Adware1 | abuses accessibility service; tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 368 | `1426fe430fb8c29f` | Adwaredropper | abuses accessibility service; captures the screen; reads the clipboard; interacts with the lock screen; hides its launcher icon | ✅ |
| APK 369 | `520b50eee2f9dc52` | Adwarepig | no high-signal capability markers | ✅ |
| APK 370 | `fc0824678f582b0b` | Adwarepig | abuses accessibility service; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; executes shell commands; starts itself at boot | ✅ |
| APK 371 | `1018da38e4879087` | Adwaretssdk | abuses accessibility service; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 372 | `80fe41b832c4b75f` | Adwaretssdk | abuses accessibility service; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 373 | `2f5c25a43b1069c0` | Agentsmith | tracks location; reads device identifiers; enumerates installed apps; installs other packages; executes shell commands; hides its launcher icon | ✅ |
| APK 374 | `850253669b80ea2b` | Agentsmith | abuses accessibility service; tracks location; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 375 | `a3e95b5774c3f4d0` | Agentsmith | abuses accessibility service; interacts with the lock screen; reads device identifiers; installs other packages; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 376 | `1eeda6306a2b12f7` | Aggressiveads | enumerates installed apps; attempts root; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 377 | `3aba867b8b91c175` | Aggressiveads | abuses accessibility service; reads notifications; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 378 | `dcb5b8d8270b4a51` | Aggressiveadware | reads notifications; tracks location; reads the clipboard; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 379 | `adcc3a2f7cef4a20` | Amongus | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; attempts root; executes shell commands; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 380 | `4fa7ded17ae2439a` | Barcodead | abuses accessibility service; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 381 | `63a7581b20136ae0` | Barcodead | uses the camera; tracks location; reads the clipboard; reads device identifiers; enumerates installed apps; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 382 | `6bc84ab1e8022032` | Barcodead | uses the camera; reads the clipboard; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon | ✅ |
| APK 383 | `246a622a21473d54` | Beitad | abuses accessibility service; reads SMS; reads notifications; records audio; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; loads code at runtime; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 384 | `0630fc8424edc0e5` | Clickfraud | abuses accessibility service; tracks location; reads device identifiers; loads code at runtime; executes shell commands; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 385 | `abc9bd88548881f1` | Clickfraud | abuses accessibility service; tracks location; reads device identifiers; loads code at runtime; executes shell commands; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 386 | `bf986d22532c8366` | Clickfraud | abuses accessibility service; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 387 | `a8beb0ec2b10f657` | Copycatz | abuses accessibility service; tracks location; reads contacts; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 388 | `ec2b4ad861c0dbef` | Covidhidad | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 389 | `802a42539133be55` | Faceappscams | requests device-admin rights; sends SMS; reads SMS; reads device identifiers | ✅ |
| APK 390 | `b59125d3028474cc` | Faceappscams | abuses accessibility service; requests device-admin rights; sends SMS; reads SMS; tracks location; reads device identifiers; hides its launcher icon | ✅ |
| APK 391 | `c26766e85530025e` | Fraudpushnotifications | tracks location; reads device identifiers; executes shell commands | ✅ |
| APK 392 | `34190a5f834c1f61` | Gretelpreinstalled | abuses accessibility service; uses the camera; tracks location; reads contacts; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; loads code at runtime; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 393 | `d34f5d32011b5384` | Gretelpreinstalled | loads code at runtime; starts itself at boot | ✅ |
| APK 394 | `faf198908a4fa738` | Gretelpreinstalled | reads device identifiers; enumerates installed apps; executes shell commands | ✅ |
| APK 395 | `010e92082ecc9c67` | Hiddad | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 396 | `03a2148de77cafde` | Hiddenad | uses the camera; tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 397 | `a7f5d648687cb99f` | Hiddenad | tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 398 | `3e045e098c26889a` | Hiddenadware | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 399 | `cf334618c708e352` | Hiddenadware | abuses accessibility service; captures the screen; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 400 | `fbb334a8dedbc84e` | Hiddenadware | abuses accessibility service; captures the screen; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 401 | `58f4bb317249cbe6` | Hiddenapp | abuses accessibility service; captures the screen; reads the clipboard; interacts with the lock screen; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 402 | `7413b8ff47379ded` | Hiddenapp | no high-signal capability markers | — |
| APK 403 | `2e2ebdf2c4319164` | Iconhiding | abuses accessibility service; captures the screen; tracks location; reads contacts; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 404 | `828132b6a72eb38e` | Iconhiding | abuses accessibility service; captures the screen; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 405 | `9b39368f98cc00a0` | Iconhiding | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 406 | `3563ba38e91b7cbc` | Ilappgallery | abuses accessibility service; reads notifications; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon | — |
| APK 407 | `a29a7defb272e28e` | Ilappgallery | abuses accessibility service; reads notifications; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon | — |
| APK 408 | `0ed627cda7e3b64f` | Ilpreinstalled | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands | ✅ |
| APK 409 | `a2a3c1a6d8f239bb` | Ilpreinstalled | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands | ✅ |
| APK 410 | `e9f8dfd16433b25b` | Infectiousads | abuses accessibility service; records audio; tracks location; reads contacts; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 411 | `daa7b780e7a2be97` | Jiooffers | sends SMS; reads SMS; tracks location; interacts with the lock screen; loads code at runtime; executes shell commands; starts itself at boot; injects JavaScript into WebViews | — |
| APK 412 | `2cd7e237cbf99e48` | Jiotarget | abuses accessibility service; sends SMS; tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; attempts root; executes shell commands; starts itself at boot; injects JavaScript into WebViews | — |
| APK 413 | `b9db0c60100099d8` | Jiotarget | sends SMS; tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; attempts root; executes shell commands; starts itself at boot; injects JavaScript into WebViews | — |
| APK 414 | `f9e5fac6a4873f0d` | Jiotarget | sends SMS; tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; attempts root; executes shell commands; starts itself at boot; injects JavaScript into WebViews | — |
| APK 415 | `0bca3976cadc0629` | Malvertising | loads code at runtime | ✅ |
| APK 416 | `9748b06507a017e6` | Minecraftmod | tracks location; reads contacts; interacts with the lock screen; reads device identifiers; installs other packages; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 417 | `a7267059bf34b6df` | Minecraftmod | abuses accessibility service; tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; loads code at runtime; attempts root; executes shell commands | ✅ |
| APK 418 | `48992501dbd8096d` | Photographyadware | abuses accessibility service; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 419 | `ebaa67113ac21482` | Photographyadware | uses the camera; tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 420 | `66C7451E7C87AD51` | Preinstalled | loads code at runtime; starts itself at boot | ✅ |
| APK 421 | `2c06380e078b7dd4` | Rainbowmix | attempts root; executes shell commands; injects JavaScript into WebViews | — |
| APK 422 | `5fffbaff328fc919` | Rottensys | abuses accessibility service; tracks location; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 423 | `9f91d68958d96b1c` | Rottensys | tracks location; reads the clipboard; reads device identifiers; installs other packages; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 424 | `0a421b0857cfe4d0` | Shopaholic | enumerates installed apps; loads code at runtime; starts itself at boot | ✅ |
| APK 425 | `0b54b822683a70b9` | Shopaholic | enumerates installed apps; loads code at runtime; starts itself at boot | ✅ |
| APK 426 | `0b682e9cae5b8623` | Shopaholic | enumerates installed apps; loads code at runtime; starts itself at boot | ✅ |
| APK 427 | `42bd23110fbfde71` | Starswallpaper | tracks location; reads device identifiers; executes shell commands; injects JavaScript into WebViews | — |
| APK 428 | `f2aa425d0b30e489` | Tekyamalware | abuses accessibility service; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 429 | `116ce2ece90b4b4e` | Trojanclicker | abuses accessibility service; captures the screen; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; injects JavaScript into WebViews | — |
| APK 430 | `59ec51a43992698a` | Trojanclicker | abuses accessibility service; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 431 | `debb15f426235d68` | Urlshortener | loads code at runtime; hides its launcher icon | ✅ |
| APK 432 | `4373399d2c811d00` | Xhelper | loads code at runtime | ✅ |
| APK 433 | `59acb21b05a16c08` | Xhelper | abuses accessibility service; captures the screen; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; attempts root; executes shell commands; injects JavaScript into WebViews | — |
| APK 434 | `b5ccbfd13078a341` | Xhelper | no high-signal capability markers | — |
| APK 435 | `d6592f915bf11997` | Xhelper | loads code at runtime | ✅ |
| APK 436 | `d9e523cae411d2bc` | Xhelper | loads code at runtime | ✅ |

### Adware / ad fraud — family notes

- **Adultswine** — Adware that displays pornographic ads inside children's games and pushes scareware and premium-rate subscriptions.

---

## SMS fraud & phishing

*76 samples · 57 installable on x86_64*

| # | Sample ID | Family | What it does | x86 |
|---|---|---|---|---|
| APK 437 | `aa830a497b83a922` | Bluefinphish | tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; loads code at runtime; attempts root; executes shell commands; starts itself at boot; injects JavaScript into WebViews | — |
| APK 438 | `2273af79cae07c3d` | Bread | abuses accessibility service; sends SMS; reads SMS; tracks location; reads device identifiers; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 439 | `35027baae5178b56` | Bread | abuses accessibility service; requests device-admin rights; tracks location; reads contacts; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; injects JavaScript into WebViews | — |
| APK 440 | `e674fb1705779c2e` | Bread | abuses accessibility service; tracks location; reads device identifiers; executes shell commands; starts itself at boot; injects JavaScript into WebViews | — |
| APK 441 | `b7070a1fa932fe1c` | Ch Covidfakecoronatracker | abuses accessibility service; requests device-admin rights; captures the screen; interacts with the lock screen; loads code at runtime; hides its launcher icon | ✅ |
| APK 442 | `a2fba41933c2043c` | Ch Covidsmsworm | abuses accessibility service; sends SMS; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 443 | `66c4513025128719` | Covid Agedetector | loads code at runtime | ✅ |
| APK 444 | `ef80429d554a6f7a` | Covid Covidmap | abuses accessibility service; requests device-admin rights; interacts with the lock screen; loads code at runtime; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 445 | `36022a7280f87689` | Covid Lures † | abuses accessibility service; requests device-admin rights; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; installs other packages; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 446 | `48dae89653161e7c` | Covid Lures † | loads code at runtime | ✅ |
| APK 447 | `6947ff1be3734aad` | Covid Lures † | loads code at runtime | ✅ |
| APK 448 | `6b5ad8ac124e65f1` | Covid Lures † | loads code at runtime | ✅ |
| APK 449 | `b11e45e1f7f4dca9` | Covifakecoronatest | abuses accessibility service; requests device-admin rights; captures the screen; interacts with the lock screen; loads code at runtime; hides its launcher icon | ✅ |
| APK 450 | `bbe84ba545d652d9` | Fakeaarogyasetu † | abuses accessibility service; requests device-admin rights; sends SMS; records audio; uses the camera; interacts with the lock screen; reads device identifiers; installs other packages; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 451 | `bfa19e91bb4b25d3` | Fakeaarogyasetu † | abuses accessibility service; requests device-admin rights; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; installs other packages; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 452 | `df5698d5aef850b2` | Fakeaarogyasetu † | abuses accessibility service; requests device-admin rights; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; installs other packages; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 453 | `e5e44ac40123023e` | Fakeaarogyasetu † | abuses accessibility service; requests device-admin rights; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; installs other packages; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 454 | `c8e18e288567dcef` | Fakeapps | abuses accessibility service; captures the screen; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; attempts root; executes shell commands; injects JavaScript into WebViews | — |
| APK 455 | `e7fc4efa7cdc51bf` | Fakeapps | abuses accessibility service; captures the screen; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; attempts root; executes shell commands; injects JavaScript into WebViews | — |
| APK 456 | `73107da87705c19c` | Fakeav | abuses accessibility service; tracks location; reads contacts; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; attempts root; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 457 | `8476aa9e1887fadd` | Fakeav | abuses accessibility service; captures the screen; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; attempts root; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 458 | `fd6ae5a3d73d9f13` | Fakeav | abuses accessibility service; captures the screen; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 459 | `476b68a650223780` | Fakecontact | executes shell commands; starts itself at boot | ✅ |
| APK 460 | `66b3529f7589cac6` | Fakecontact | abuses accessibility service; requests device-admin rights; reads SMS; reads notifications; captures the screen; records audio; interacts with the lock screen; loads code at runtime; executes shell commands; hides its launcher icon | ✅ |
| APK 461 | `c448ae9ad80f088e` | Fakecontact | abuses accessibility service; requests device-admin rights; reads SMS; reads notifications; captures the screen; records audio; interacts with the lock screen; loads code at runtime; executes shell commands; hides its launcher icon | ✅ |
| APK 462 | `2c428b6e60950590` | Fakeeshop | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands | ✅ |
| APK 463 | `b91d45e2b33d0446` | Fakeeshop | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers | ✅ |
| APK 464 | `6e5572c5be9fc6d3` | Fakevalorant | abuses accessibility service; tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 465 | `a5d2905375c08bd5` | Fakevalorant | abuses accessibility service; tracks location; reads device identifiers | ✅ |
| APK 466 | `e640eb702de37deb` | Fakezoom | reads SMS; records audio; uses the camera; tracks location; reads call logs; reads device identifiers; installs other packages; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 467 | `102ae804e3382824` | Fleeceware | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 468 | `96b7a6939876bedd` | Fleeceware | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands | ✅ |
| APK 469 | `3d3db692be45e7bd` | Fraud Financial Apps | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; hides its launcher icon; starts itself at boot | ✅ |
| APK 470 | `6ba1de1c1b1294ed` | Fraud Financial Apps | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 471 | `294a7b0556560785` | Grifthorse | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 472 | `92a9bb5891fac55e` | Grifthorse | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 473 | `2cc9ab72f12baa8c` | Harly | abuses accessibility service; reads notifications; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 474 | `2b798952092702db` | Ilbillingfraud | abuses accessibility service; reads notifications; tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 475 | `635650da6e3ed40b` | Ilbillingfraud | abuses accessibility service; reads notifications; tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 476 | `9cf5088d9c286edd` | Ilbillingfraud | tracks location; reads device identifiers; executes shell commands | ✅ |
| APK 477 | `7229dc5304cc5f9f` | Ilworm | reads notifications; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 478 | `09ba92f2f28065e1` | Joker † | executes shell commands | ✅ |
| APK 479 | `0e5559546c2c01af` | Joker † | abuses accessibility service; tracks location; reads the clipboard; reads device identifiers; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 480 | `1416f440d371dc47` | Joker † | interacts with the lock screen; executes shell commands; injects JavaScript into WebViews | — |
| APK 481 | `2086f0d40e611c25` | Joker † | abuses accessibility service; tracks location; reads the clipboard; reads device identifiers; executes shell commands; injects JavaScript into WebViews | — |
| APK 482 | `226e9c5ca45facb9` | Joker † | abuses accessibility service; reads notifications; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 483 | `4a0d873780a7132d` | Joker † | abuses accessibility service; reads notifications; captures the screen; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 484 | `5ec214704b63d931` | Joker † | abuses accessibility service; reads notifications; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 485 | `6e05b674fb8725a4` | Joker † | abuses accessibility service; reads notifications; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 486 | `77a6c1c2f782c699` | Joker † | abuses accessibility service; captures the screen; records audio; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands | ✅ |
| APK 487 | `7b31ed2c2245c0dc` | Joker † | reads SMS; records audio; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 488 | `a211d684f1165d81` | Joker † | abuses accessibility service; reads notifications; records audio; tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 489 | `a6f5c8d5d10b1d7d` | Joker † | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands | ✅ |
| APK 490 | `bce3e7080721b261` | Joker † | uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 491 | `ccdced91f47f37d7` | Joker † | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; installs other packages; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 492 | `d36be817f7dce671` | Joker † | abuses accessibility service; reads notifications; interacts with the lock screen; loads code at runtime; executes shell commands; injects JavaScript into WebViews | — |
| APK 493 | `e9261a376639ff3f` | Jokernew | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 494 | `3be0e1a538be0574` | Jokerplay | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 495 | `a9c21f6ca4f5040f` | Jokerplay | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |
| APK 496 | `dd878e6af1201b61` | Jokerplay | reads notifications; loads code at runtime | ✅ |
| APK 497 | `05710c8525f31535` | Jokerplaystore | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 498 | `4705ce82dd8a9691` | Jokerplaystore | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 499 | `2a7d3d0734f31eb1` | Jokervariant | abuses accessibility service; tracks location; reads device identifiers; loads code at runtime; executes shell commands | ✅ |
| APK 500 | `3c5abec5b685809a` | Jokervariant | abuses accessibility service; sends SMS; reads SMS; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 501 | `c8e8080c1365da6d` | Jokervariant | abuses accessibility service; reads SMS; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 502 | `642500b644cac5d8` | Newjoker | abuses accessibility service; reads notifications; tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 503 | `661686f66d9b20cd` | Newjoker | abuses accessibility service; reads notifications; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 504 | `c57d33a136c6a526` | Premiumsms | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 505 | `34bcc9e49ef47ca8` | Smishing | abuses accessibility service; sends SMS; reads SMS; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon | ✅ |
| APK 506 | `bb722db201f4ed60` | Smishing | abuses accessibility service; sends SMS; reads SMS; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon | ✅ |
| APK 507 | `d7c75150710a6be4` | Smishing | abuses accessibility service; sends SMS; reads SMS; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon | ✅ |
| APK 508 | `7f5c5a5f57650a44` | Subscriberfraud | abuses accessibility service; reads notifications; captures the screen; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 509 | `c5ca6aa73fdcb523` | Subscriberfraud | abuses accessibility service; reads notifications; uses the camera; reads device identifiers; executes shell commands; injects JavaScript into WebViews | — |
| APK 510 | `78745bddd887cb48` | Taxpayer | sends SMS; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers | ✅ |
| APK 511 | `e014b41953876c61` | Taxpayer | requests device-admin rights; sends SMS; interacts with the lock screen | ✅ |
| APK 512 | `f24d513024256ad4` | Tiktok | sends SMS; tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; attempts root; executes shell commands; starts itself at boot; injects JavaScript into WebViews | ✅ |

### SMS fraud & phishing — family notes

- **Covid Lures** — Pandemic-themed lures - fake trackers, relief funds and health advisories - used to deliver a range of payloads.
- **Fakeaarogyasetu** — Impersonates India's COVID-19 contact-tracing app to harvest personal data and deliver spyware.
- **Joker** — Subscription fraud. Silently signs the victim up to premium WAP/SMS billing and hides the confirmation messages. Repeatedly slipped into Play.

---

## Droppers & downloaders

*72 samples · 55 installable on x86_64*

| # | Sample ID | Family | What it does | x86 |
|---|---|---|---|---|
| APK 513 | `5b7c0600e5a6d788` | Blackrose | abuses accessibility service; requests device-admin rights; interacts with the lock screen; reads device identifiers; hides its launcher icon | ✅ |
| APK 514 | `a78d33becb58e5f5` | Blackrose | abuses accessibility service; requests device-admin rights; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; executes shell commands; hides its launcher icon | ✅ |
| APK 515 | `e6d6e8c422f2cb3f` | Blackrose | abuses accessibility service; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; executes shell commands; hides its launcher icon | ✅ |
| APK 516 | `f2b585c17d0e79fd` | Blackrose | abuses accessibility service; requests device-admin rights; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; executes shell commands; hides its launcher icon | ✅ |
| APK 517 | `5a62bbaa7b08c3ff` | Blur | no high-signal capability markers | — |
| APK 518 | `c05fbe8f45ba2641` | Ch Adobot | sends SMS; reads SMS; tracks location; reads call logs; reads device identifiers; installs other packages; executes shell commands; hides its launcher icon | ✅ |
| APK 519 | `28612e3c18f179d1` | Ch Beanshell | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 520 | `57eb0919e5b8eee2` | Ch Beanshell | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 521 | `dd2c4abe20185af3` | Chsystemupdater | abuses accessibility service; reads notifications; records audio; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 522 | `e9c74adeb0fb209c` | Chsystemupdater | abuses accessibility service; reads notifications; captures the screen; records audio; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 523 | `bd5c4f6722728766` | Covidmetasploit | abuses accessibility service; captures the screen; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 524 | `fb914d05797fdf5e` | Covidmetasploit | loads code at runtime; hides its launcher icon; starts itself at boot | ✅ |
| APK 525 | `8ae20794d2fc7659` | Covidnautilus | reads device identifiers; loads code at runtime; executes shell commands | ✅ |
| APK 526 | `5db521d8bafa37bc` | Cve | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands | ✅ |
| APK 527 | `8b6642efb498f829` | Cve | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; starts itself at boot | ✅ |
| APK 528 | `21392ae9e06b4541` | Darkherring | abuses accessibility service; captures the screen; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 529 | `e92dc4eb0bb3894f` | Darkherring | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 530 | `3ce0068c5cf299a8` | Dew18 | abuses accessibility service; reads SMS; tracks location; reads device identifiers; enumerates installed apps; executes shell commands; starts itself at boot | ✅ |
| APK 531 | `667f905267e9cb9e` | Dew18 | abuses accessibility service; reads SMS; tracks location; reads device identifiers; enumerates installed apps; executes shell commands; starts itself at boot | ✅ |
| APK 532 | `cf3fc9085c1f089b` | Dew18 | abuses accessibility service; reads SMS; tracks location; reads device identifiers; enumerates installed apps; executes shell commands; starts itself at boot | ✅ |
| APK 533 | `4bf0341eb53a34b3` | Dropper | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 534 | `75c7439af38486ad` | Dropper | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 535 | `a0962f1321a32871` | Dropper | uses the camera; tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 536 | `4a01cad9af92247b` | Droppersgoogleplay | abuses accessibility service; captures the screen; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; executes shell commands | ✅ |
| APK 537 | `a13bc7fedb3b0a4d` | Droppersgoogleplay | tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 538 | `1689508730fed5ec` | Evasive | interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 539 | `b8be6a5814192d58` | Evasive | interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 540 | `22d0e9abc0cd8c6d` | Flexnet | abuses accessibility service; requests device-admin rights; sends SMS; reads SMS; reads device identifiers; installs other packages; hides its launcher icon; starts itself at boot | ✅ |
| APK 541 | `358f9c6c04b27ed5` | Ghost Team † | abuses accessibility service; tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 542 | `490C59836DE17622` | Ghost Team † | abuses accessibility service; tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 543 | `5942BB3BC9511D8D` | Ghost Team † | abuses accessibility service; tracks location; interacts with the lock screen; reads device identifiers; installs other packages; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 544 | `a0c3c5f5b4853f13` | Ghost Team † | abuses accessibility service; tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 545 | `f6feabac83250af4` | Ghost Team † | abuses accessibility service; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 546 | `ea069a5c96dc1db0` | Insidiousmalware | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers | ✅ |
| APK 547 | `f17aebc741957aa2` | Insidiousmalware | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers | ✅ |
| APK 548 | `329B9C5670ECDF25` | Kotlin Malware | abuses accessibility service; sends SMS; reads SMS; tracks location; reads contacts; reads device identifiers; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 549 | `5886316C0B54BBB7` | Kotlin Malware | abuses accessibility service; sends SMS; reads SMS; tracks location; reads contacts; reads device identifiers; loads code at runtime; executes shell commands; injects JavaScript into WebViews | — |
| APK 550 | `621092856E20E628` | Kotlin Malware | abuses accessibility service; sends SMS; reads SMS; tracks location; reads contacts; reads device identifiers; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 551 | `77D0C7DD4B3D87BE` | Kotlin Malware | abuses accessibility service; sends SMS; reads SMS; tracks location; reads device identifiers; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 552 | `AEEF3FF7CC543BBA` | Kotlin Malware | abuses accessibility service; sends SMS; reads SMS; tracks location; reads contacts; reads device identifiers; loads code at runtime; executes shell commands; injects JavaScript into WebViews | — |
| APK 553 | `3a24b30f8ed5ed87` | Maliciousdev | abuses accessibility service; interacts with the lock screen; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 554 | `a9b6ad7233eed5b5` | Mobok | reads notifications; tracks location; reads device identifiers; installs other packages; loads code at runtime; executes shell commands | — |
| APK 555 | `e750766c16eca950` | Mobok | reads notifications; tracks location; reads device identifiers; installs other packages; loads code at runtime; executes shell commands | — |
| APK 556 | `fbfa4eaf010acc12` | Mobok | abuses accessibility service; reads notifications; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands; hides its launcher icon | — |
| APK 557 | `630a42a76fc59b5f` | Packer | no high-signal capability markers | — |
| APK 558 | `13d82505971a039d` | Panini | loads code at runtime; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 559 | `54061cef996c018e` | Panini | loads code at runtime; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 560 | `86d5721365d5df46` | Panini | loads code at runtime; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 561 | `ab39d823317d8d45` | Panini | loads code at runtime; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 562 | `b896f7dd71b33c90` | Panini | loads code at runtime; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 563 | `0a8298d77996ec1d` | Persistent Malware | abuses accessibility service; captures the screen; records audio; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 564 | `2a3a20788f04d5db` | Qrmalware | abuses accessibility service; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 565 | `8e4750fcf8bee1fe` | Qrmalware | abuses accessibility service; tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; injects JavaScript into WebViews | ✅ |
| APK 566 | `08a1ddc4f080a5be` | Rootingmalware | abuses accessibility service; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; executes shell commands; hides its launcher icon | — |
| APK 567 | `eb576d0686ec12ca` | Rootingmalware | abuses accessibility service; reads SMS; tracks location; interacts with the lock screen; reads device identifiers; executes shell commands; hides its launcher icon | — |
| APK 568 | `5beed99255d76ef9` | Suspiciouspacked | abuses accessibility service; loads code at runtime | — |
| APK 569 | `2ff501b0a0607000` | Tarambuka | reads SMS; records audio; uses the camera; tracks location; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 570 | `5e0cbe1e6ab99cbb` | Tarambuka | reads SMS; records audio; uses the camera; tracks location; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 571 | `f9bfc7d65d43cb46` | Tarambuka | reads SMS; records audio; tracks location; reads device identifiers; enumerates installed apps; executes shell commands; hides its launcher icon; starts itself at boot | ✅ |
| APK 572 | `45149b486cdb79c7` | Thanksgivingmalware | abuses accessibility service; sends SMS; tracks location; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 573 | `b8eae55735403924` | Thanksgivingmalware | no high-signal capability markers | — |
| APK 574 | `fa87b95eead4d43b` | Thanksgivingmalware | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 575 | `0adb3060463e510e` | Timermalware | abuses accessibility service; requests device-admin rights; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 576 | `50641bcc05d0c625` | Timermalware | abuses accessibility service; requests device-admin rights; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 577 | `55be3fa0193318a5` | Timermalware | abuses accessibility service; requests device-admin rights; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 578 | `6d24385ce8aa3b18` | Timermalware | abuses accessibility service; requests device-admin rights; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 579 | `8c0d626fafbe796c` | Timermalware | abuses accessibility service; requests device-admin rights; uses the camera; tracks location; interacts with the lock screen; reads device identifiers; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | ✅ |
| APK 580 | `3055fc207f21d414` | Trojandownloader | abuses accessibility service; interacts with the lock screen; loads code at runtime; executes shell commands; injects JavaScript into WebViews | ✅ |
| APK 581 | `32c3c1732d8a5b29` | Trojandownloader | abuses accessibility service; reads the clipboard; interacts with the lock screen; loads code at runtime; executes shell commands; hides its launcher icon; injects JavaScript into WebViews | — |
| APK 582 | `4530e38a52fa5424` | Trojandropper | reads notifications; tracks location; reads contacts; reads device identifiers; loads code at runtime; executes shell commands | — |
| APK 583 | `b2fec79084611ad8` | Twistedsdlc | interacts with the lock screen; loads code at runtime | ✅ |
| APK 584 | `9c2b78a3c88ac698` | Updatesforsamsung | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; enumerates installed apps; installs other packages; loads code at runtime; attempts root; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | — |

### Droppers & downloaders — family notes

- **Ghost Team** — Credential stealer targeting Facebook logins, bundled with aggressive advertising.

---

## Ransomware

*14 samples · 8 installable on x86_64*

| # | Sample ID | Family | What it does | x86 |
|---|---|---|---|---|
| APK 585 | `1dfc2e6f96727ab1` | Covidslocker | executes shell commands; starts itself at boot | ✅ |
| APK 586 | `698aa564ba543d8b` | Covidslocker | executes shell commands; starts itself at boot | ✅ |
| APK 587 | `6e3d57271a1c0e8e` | Covidslocker | executes shell commands; starts itself at boot | ✅ |
| APK 588 | `8fc2e3254eabdfce` | Covidslocker | executes shell commands; starts itself at boot | ✅ |
| APK 589 | `cbd9275705149031` | Cyberpunkrsm | tracks location; interacts with the lock screen; reads device identifiers; executes shell commands | — |
| APK 590 | `6904c283c8e4a7a2` | Lockerarabic | executes shell commands; starts itself at boot | ✅ |
| APK 591 | `a39439dbe22a5642` | Msoftransomware | loads code at runtime | ✅ |
| APK 592 | `381134ea0f0be535` | Ransomwarecrydroid | no high-signal capability markers | ✅ |
| APK 593 | `61f73bf90c3234fa` | Ransomwarefilecoder | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; starts itself at boot | — |
| APK 594 | `924e8a1c0d7fba2b` | Ransomwarefilecoder | abuses accessibility service; captures the screen; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; starts itself at boot | — |
| APK 595 | `a145ca02d3d0a084` | Sauronlocker | abuses accessibility service; tracks location; reads device identifiers; hides its launcher icon | ✅ |
| APK 596 | `2ffd539d462847be` | Slockerwannacry | abuses accessibility service; tracks location; reads the clipboard; reads device identifiers; executes shell commands; hides its launcher icon | — |
| APK 597 | `200d8f98c326fc65` | Wannalocker | abuses accessibility service; tracks location; reads the clipboard; reads device identifiers; executes shell commands; hides its launcher icon | — |
| APK 598 | `36f40d5a11d886a2` | Wannalocker | abuses accessibility service; tracks location; reads the clipboard; reads device identifiers; executes shell commands; hides its launcher icon | — |

---

## Cryptominers

*8 samples · 4 installable on x86_64*

| # | Sample ID | Family | What it does | x86 |
|---|---|---|---|---|
| APK 599 | `86507924e47908ad` | Clipper | abuses accessibility service; tracks location; reads the clipboard; reads device identifiers; uses Telegram as a channel | ✅ |
| APK 600 | `613871b4152b9b57` | Cryptominer † | abuses accessibility service; captures the screen; records audio; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; installs other packages; loads code at runtime; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 601 | `c4f491f9bb3a58e4` | Cryptominer † | abuses accessibility service; captures the screen; records audio; uses the camera; tracks location; reads the clipboard; interacts with the lock screen; reads device identifiers; installs other packages; loads code at runtime; executes shell commands; hides its launcher icon; starts itself at boot; injects JavaScript into WebViews | ✅ |
| APK 602 | `70b07a67b618a635` | Cryptostealer | abuses accessibility service; tracks location; reads the clipboard; reads device identifiers; uses Telegram as a channel | ✅ |
| APK 603 | `7fbf758feaf4d992` | Hiddenminer † | abuses accessibility service; requests device-admin rights; reads device identifiers; executes shell commands; hides its launcher icon | — |
| APK 604 | `d21899bdab5b1d78` | Hiddenminer † | requests device-admin rights; reads device identifiers; executes shell commands; hides its launcher icon | — |
| APK 605 | `e62c034516f28a01` | Hiddenminer † | requests device-admin rights; reads device identifiers; executes shell commands; hides its launcher icon | — |
| APK 606 | `fd30b04ce4a732fb` | Hiddenminer † | requests device-admin rights; reads device identifiers; executes shell commands; hides its launcher icon | — |

### Cryptominers — family notes

- **Cryptominer** — Hidden cryptocurrency mining, consuming battery and CPU for the operator's benefit.
- **Hiddenminer** — Cryptocurrency miner that runs unthrottled, to the point of physically damaging devices through overheating.

---
