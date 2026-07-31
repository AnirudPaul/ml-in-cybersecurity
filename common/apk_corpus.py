"""Finding the actual samples inside the Android malware year-repos.

The five repositories are not consistent about how a sample is stored. Out of the
648 file entries across the 317 AES-encrypted archives:

    444  end in ``.apk``
    184  are a bare sha256 hash with no extension at all
     20  use ``.bin`` / ``.zip`` / ``.zpk`` / ``.txt``, and a few of those are a
         *second* zip with the real APK inside it

Filtering entries on ``name.endswith(".apk")`` therefore threw away 204 samples -
and because whole repositories use the bare-hash convention, it silently skipped
**104 family archives end to end**. Those families never reached the model at all,
which matters a lot in a corpus where the smallest class had four samples.

So we do not trust the file name. We read the bytes and sniff: a real APK is a zip
whose central directory contains ``AndroidManifest.xml``. If an entry turns out to
be a plain zip wrapping an APK, we unwrap it one level and use what is inside.

Nothing here executes a sample. Bytes are decrypted from the AES archive straight
into memory and handed to the caller; they are never written to disk.
"""
from __future__ import annotations

import io
import zipfile
from typing import Iterator

import pyzipper

from common.paths import APK_PASSWORD

# A sample bigger than this is almost certainly a repo artefact (a full dataset
# dump, a video). Reading it would stall a worker for minutes.
MAX_SAMPLE_BYTES = 200 * 1024 * 1024

# Entries that are clearly repository documentation rather than a sample. We
# still sniff everything else, including bare hashes and .bin/.txt.
DOC_SUFFIXES = (".md", ".pdf", ".csv", ".json", ".html", ".png", ".jpg", ".gif")


def is_apk(raw: bytes) -> bool:
    """True if these bytes are an Android package (zip + AndroidManifest.xml)."""
    if len(raw) < 512 or raw[:2] != b"PK":
        return False
    try:
        names = zipfile.ZipFile(io.BytesIO(raw)).namelist()
    except Exception:
        return False
    return "AndroidManifest.xml" in names


def _inner_apks(raw: bytes) -> list[bytes]:
    """A few samples are a plain zip with the APK inside. Unwrap one level."""
    try:
        z = zipfile.ZipFile(io.BytesIO(raw))
    except Exception:
        return []
    out = []
    for n in z.namelist():
        if n.endswith("/"):
            continue
        try:
            inner = z.read(n)
        except Exception:
            continue
        if is_apk(inner):
            out.append(inner)
    return out


def iter_samples(zip_path) -> Iterator[tuple[str, bytes]]:
    """Yield ``(sample_id, apk_bytes)`` for every real APK in one family archive.

    ``sample_id`` is the entry's base name, trimmed to 64 characters - for most of
    the corpus that is already the sample's sha256, which is what the static and
    dynamic feature tables are joined on.
    """
    try:
        z = pyzipper.AESZipFile(zip_path)
        z.setpassword(APK_PASSWORD)
        names = z.namelist()
    except Exception as exc:
        print(f"  ! cannot open {zip_path.name}: {exc}")
        return

    for name in names:
        if name.endswith("/"):
            continue
        low = name.lower()
        if low.endswith(DOC_SUFFIXES):
            continue
        try:
            info = z.getinfo(name)
            if info.file_size > MAX_SAMPLE_BYTES:
                continue
            raw = z.read(name)
        except Exception:
            continue

        base = name.split("/")[-1][:64]
        if is_apk(raw):
            yield base, raw
            continue
        # Not an APK itself - it may be a zip wrapping one.
        for i, inner in enumerate(_inner_apks(raw)):
            yield (base if i == 0 else f"{base}#{i}"), inner
