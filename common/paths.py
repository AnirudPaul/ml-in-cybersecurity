"""Central location for every dataset and output path used by the practicals.

Nothing in this project writes into `Raw Datasets/` - it is treated as read-only
source material. All generated files land under `artifacts/`.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

RAW = ROOT / "Raw Datasets"

# --- Practical 1: Intrusion Detection (CIC-IDS2017) ---
CICIDS = RAW / "cic-ids2017"
# Tuesday is the capture day that contains the SSH-Patator brute-force campaign.
CICIDS_BRUTEFORCE = CICIDS / "Tuesday-WorkingHours.pcap_ISCX.csv"

# --- Practical 2: Anomaly Identification (CIC-Bell-DNS-EXF-2021) ---
DNS_EXF = RAW / "CICBellEXFDNS2021" / "CSV"
DNS_EXF_BENIGN = DNS_EXF / "Benign"
DNS_EXF_LIGHT = DNS_EXF / "Attack_Light_Benign"
DNS_EXF_HEAVY = DNS_EXF / "Attack_heavy_Benign"

# --- Practical 3: Malware Classification (Android APK corpus) ---
# The zips are AES-encrypted with the standard malware-repo password.
APK_PASSWORD = b"infected"
APK_DIRS = [
    RAW / "AndroidMalware_2018-master",
    RAW / "AndroidMalware_2019-master",
    RAW / "AndroidMalware_2020-master",
    RAW / "AndroidMalware_2021-main",
    RAW / "AndroidMalware_2022-main",
]

# --- Practical 4: Insider Threat Detection (CERT r4.2) ---
CERT = RAW / "CERT Database" / "r4.2"
CERT_LOGON = CERT / "logon.csv"
CERT_DEVICE = CERT / "device.csv"
CERT_FILE = CERT / "file.csv"
CERT_HTTP = CERT / "http.csv"
CERT_EMAIL = CERT / "email.csv"
CERT_LDAP = CERT / "LDAP"
CERT_ANSWERS = RAW / "CERT Database" / "answers"

# --- Generated output ---
ARTIFACTS = ROOT / "artifacts"
FEATURES = ARTIFACTS / "features"
MODELS = ARTIFACTS / "models"
REPORTS = ARTIFACTS / "reports"

for _d in (FEATURES, MODELS, REPORTS):
    _d.mkdir(parents=True, exist_ok=True)


def require(path: Path, hint: str = "") -> Path:
    """Fail loudly and usefully when a dataset is missing."""
    if not path.exists():
        raise FileNotFoundError(
            f"Missing dataset: {path}\n"
            f"{hint or 'Check that Raw Datasets/ is fully extracted.'}"
        )
    return path
