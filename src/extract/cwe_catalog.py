"""MITRE CWE catalog feed client (issue 003).

Fetches and parses the MITRE CWE list CSV — the static weakness dictionary (~960 entries)
that gives each ``cwe_id`` a human-readable name, abstraction level, and description. Like
the KEV (001) and EPSS (002) clients this is a *single bulk download* reusing
``_request_with_retry`` (no circuit breaker, no API key); the feed URL is overridable via
``CWE_CATALOG_URL``.

MITRE serves the payload **zip-compressed** (the ``.csv`` URL returns a ZIP archive
containing the CSV — discovered on the first production run; the raw bytes start with
``PK\\x03\\x04``), so the client fetches bytes and transparently extracts the CSV member;
a plain-text payload (e.g. a mirror set via ``CWE_CATALOG_URL``) is accepted as-is.
MITRE's CSV header looks like::

    "CWE-ID","Name","Weakness Abstraction","Status","Description","Extended Description",...

with a **bare numeric** id (``79``); the client normalizes it to the warehouse's
``CWE-<n>`` form so it joins ``cve_cwe_bridge`` / ``cwe_dim`` directly. Only the flat
name/abstraction/description per CWE is ingested — the full relationship graph
(parent/child, view hierarchies) is out of scope.

This module is pure HTTP + parsing (no persistence); the silver writer and the refresh
orchestrator live alongside it.
"""

import csv
import io
import os
import zipfile

import dotenv

from .cve_api import _request_with_retry
from ..logging_config import get_logger

dotenv.load_dotenv()

logger = get_logger(__name__)

CWE_CATALOG_URL = os.getenv(
    "CWE_CATALOG_URL", "https://cwe.mitre.org/data/csv/2000.csv"
)


def _normalize_cwe_id(raw):
    """Normalize a MITRE CWE id to the warehouse's ``CWE-<n>`` form.

    MITRE's CSV uses a bare numeric id (``79``); the warehouse keys on ``CWE-79``. Accepts
    an already-prefixed id too (idempotent). Returns ``None`` for a blank/invalid id.
    """
    raw = (raw or "").strip()
    if not raw:
        return None
    num = raw[4:].strip() if raw.upper().startswith("CWE-") else raw
    return f"CWE-{num}" if num else None


def _payload_text(raw):
    """The CSV text of a catalog payload, whatever the transport wrapped it in.

    MITRE serves the ``.csv`` URL as a ZIP archive; a payload starting with the ZIP
    magic has its first ``.csv`` member extracted. Bytes are decoded as UTF-8
    (BOM-tolerant); ``str`` passes through (a mirror serving plain text just works).
    """
    if raw is None:
        return ""
    if isinstance(raw, str):
        return raw
    if raw[:4] == b"PK\x03\x04":
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            names = archive.namelist()
            csv_name = next((n for n in names if n.lower().endswith(".csv")),
                            names[0] if names else None)
            if csv_name is None:
                return ""
            raw = archive.read(csv_name)
    return raw.decode("utf-8-sig", errors="replace")


def _parse_cwe_csv(text):
    """Parse the MITRE CWE CSV text into normalized ``{cwe_id, name, abstraction,
    description}`` records.

    Strips a leading UTF-8 BOM (MITRE's CSV often carries one, which would otherwise
    corrupt the first header name), normalizes the id, and skips rows with no usable id.
    ``newline=''`` keeps the reader from mangling the embedded newlines MITRE's quoted
    description fields contain.
    """
    text = text.lstrip(chr(0xFEFF))  # strip a leading UTF-8 BOM if present
    out = []
    for row in csv.DictReader(io.StringIO(text, newline="")):
        cwe_id = _normalize_cwe_id(row.get("CWE-ID"))
        if cwe_id is None:
            continue
        out.append({
            "cwe_id": cwe_id,
            "name": row.get("Name"),
            "abstraction": row.get("Weakness Abstraction"),
            "description": row.get("Description"),
        })
    return out


def fetch_cwe_catalog():
    """Fetch the MITRE CWE catalog and return normalized per-CWE records.

    Single bulk download via the shared retry helper (no API key, no params). The raw
    bytes are fetched (MITRE zip-compresses the payload — see :func:`_payload_text`),
    the CSV extracted/decoded, and ids normalized to ``CWE-<n>``. An empty or
    header-only feed yields ``[]``. Each record is ``{cwe_id, name, abstraction,
    description}``.
    """
    raw = _request_with_retry(CWE_CATALOG_URL, {}, parse=lambda r: r.content)
    records = _parse_cwe_csv(_payload_text(raw))
    logger.info("cwe catalog: parsed %d weakness definition(s)", len(records))
    return records
