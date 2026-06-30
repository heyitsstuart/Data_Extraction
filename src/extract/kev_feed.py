"""CISA KEV (Known Exploited Vulnerabilities) feed client (issue 001).

Fetches and parses the CISA KEV catalog — a single bulk JSON feed
(``known_exploited_vulnerabilities.json``, ~1,300 entries keyed by CVE) carrying both
prioritization *signals* (known-exploited, date added, CISA due date, known-ransomware-
campaign use) and *descriptive text* (vulnerability name, short description, required
action).

This is the pattern-setting source client for the enrichment slices (EPSS/CWE follow):
it is a *single bulk download*, so it reuses ``_request_with_retry`` (the same
exponential-backoff + Retry-After helper the CVE/CPE APIs use) but needs **no** circuit
breaker — retry on the one request suffices. KEV is public and needs no API key. The feed
URL is overridable via ``CISA_KEV_URL`` (consistent with ``NVD_API_URL`` /
``NVD_CPE_API_URL``).

This module is pure HTTP + parsing (no persistence), so it is unit-testable with mocked
requests; the silver writer and the refresh orchestrator live alongside it.
"""

import os

import dotenv

from .cve_api import _request_with_retry
from ..logging_config import get_logger

dotenv.load_dotenv()

logger = get_logger(__name__)

KEV_FEED_URL = os.getenv(
    "CISA_KEV_URL",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
)


def _normalize_entry(entry):
    """Map one CISA KEV vulnerability object to a flat per-CVE record.

    Returns ``None`` for an entry with no ``cveID`` (it cannot key into the warehouse).
    ``knownRansomwareCampaignUse`` is CISA's free-text "Known"/"Unknown" string; it is
    folded to a boolean (``True`` only when explicitly "Known").
    """
    cve_id = entry.get("cveID")
    if not cve_id:
        return None
    return {
        "cve_id": cve_id,
        "vendor_project": entry.get("vendorProject"),
        "product": entry.get("product"),
        "vulnerability_name": entry.get("vulnerabilityName"),
        "date_added": entry.get("dateAdded") or None,
        "short_description": entry.get("shortDescription"),
        "required_action": entry.get("requiredAction"),
        "due_date": entry.get("dueDate") or None,
        "known_ransomware_use":
            (entry.get("knownRansomwareCampaignUse") or "").strip().lower() == "known",
    }


def fetch_kev_catalog():
    """Fetch the CISA KEV catalog and return normalized per-CVE records.

    Single bulk JSON download via the shared retry helper (no API key, no params).
    Entries without a ``cveID`` are skipped; an empty or absent ``vulnerabilities`` array
    yields ``[]``. Each record is ``{cve_id, vendor_project, product, vulnerability_name,
    date_added, short_description, required_action, due_date, known_ransomware_use}``.
    """
    data = _request_with_retry(KEV_FEED_URL, {})
    vulns = (data or {}).get("vulnerabilities", []) or []
    out = []
    for entry in vulns:
        record = _normalize_entry(entry)
        if record is not None:
            out.append(record)
    logger.info("kev feed: parsed %d known-exploited entr(y/ies)", len(out))
    return out
