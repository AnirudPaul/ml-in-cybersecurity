# Datasets — where they come from, and why they are not here

**Nothing in `Raw Datasets/` is committed to this repository.** Two reasons:

1. **Size.** The four datasets total roughly 20 GB. The CERT HTTP log alone is
   14 GB.
2. **Safety.** The P3 corpus is *live Android malware* — banking trojans with
   credential-overlay capability, commercial surveillance implants, SMS worms,
   and RATs with command-and-control code that is in some cases still active.
   **This project does not redistribute malware.** Get it from its publisher,
   under their terms, and handle it accordingly.

`artifacts/reports/` **is** committed — 65 metric reports, 49 confusion matrices
and the ROC curves. Every number quoted in the documentation can be checked
without downloading a single byte of source data.

---

## What to download, and where to put it

The paths the code expects are all defined in one place, `common/paths.py`.

| Practical | Dataset | Source | Goes in |
|---|---|---|---|
| P1 | CIC-IDS2017 | [unb.ca/cic/datasets/ids-2017.html](https://www.unb.ca/cic/datasets/ids-2017.html) | `Raw Datasets/cic-ids2017/` |
| P2 | CIC-Bell-DNS-EXF-2021 | [unb.ca/cic/datasets/dns-exf-2021.html](https://www.unb.ca/cic/datasets/dns-exf-2021.html) | `Raw Datasets/CICBellEXFDNS2021/` |
| P3 | Android Malware 2018–2022 | shared by the course instructor | `Raw Datasets/AndroidMalware_<year>-master/` |
| P4 | CERT Insider Threat r4.2 | [kilthub.cmu.edu](https://kilthub.cmu.edu/articles/dataset/Insider_Threat_Test_Dataset/12841247) | `Raw Datasets/CERT Database/r4.2/` |

Expected layout:

```
Raw Datasets/
  cic-ids2017/
    Tuesday-WorkingHours.pcap_ISCX.csv        <- P1 uses this one
  CICBellEXFDNS2021/
    CSV/
      Benign/  Attack_Light_Benign/  Attack_heavy_Benign/
  AndroidMalware_2018-master/ ... _2022-main/  <- AES zips, password "infected"
  CERT Database/
    r4.2/    logon.csv  device.csv  file.csv  email.csv  http.csv  LDAP/
    answers/ r4.2-1/  r4.2-2/  r4.2-3/
```

Only the Tuesday CIC-IDS2017 capture is needed for P1 (it holds the SSH-Patator
campaign). The other capture days are useful if you extend the work to DDoS or
port scanning.

---

## Handling the malware corpus

The archives are AES-encrypted with the password `infected` — the long-standing
convention for malware distribution, which exists so samples cannot be
accidentally opened or auto-scanned into quarantine.

This project **never executes a sample and never writes one to disk.** APKs are
decrypted from their archive straight into memory, parsed there, and discarded
(`common/apk_corpus.py`). That is a deliberate design constraint, not an
implementation detail — the reasoning is in
[docs/SANDBOX_METHODOLOGY.md](docs/SANDBOX_METHODOLOGY.md).

If you extend this with real dynamic analysis, that document also gives the
isolation requirements. They are not optional.

---

## Licensing

Each dataset carries its **own** licence and citation requirements, set by its
publisher — the MIT licence on this repository covers only the code and
documentation. If you use these datasets in your own work, cite the original
authors:

- **CIC-IDS2017** — Sharafaldin, Lashkari & Ghorbani, *Toward Generating a New
  Intrusion Detection Dataset and Intrusion Traffic Characterization*, ICISSP 2018.
- **CIC-Bell-DNS-EXF-2021** — Mahdavifar et al., *Lightweight Hybrid Detection of
  Data Exfiltration using DNS based on Machine Learning*, 2021.
- **CERT Insider Threat Test Dataset** — Lindauer, Carnegie Mellon University
  Software Engineering Institute.
