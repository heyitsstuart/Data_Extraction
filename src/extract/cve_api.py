import os
import re
import requests

import dotenv

import time
import random
import threading
from datetime import datetime, timezone

from ..transform.reference_extractor import extract_references
from ..logging_config import get_logger

dotenv.load_dotenv()

logger = get_logger(__name__)

API_URL = os.getenv("NVD_API_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0")
API_KEY = os.getenv("NVD_API_KEY", "")

# NVD rate limits: 50 requests / rolling 30s with an API key, 5 / 30s without.
# We pace proactively to just under the cap so we never trip 429s. This is the
# main reason a clean CPE-dictionary harvest is slow under the old code: without
# pacing it bursts past the cap, eats 429s, and pays escalating exponential
# backoff (1→2→4→8→16s) on every one — and a run of 429s can exhaust the retry
# budget and abort the whole harvest. Steady pacing avoids all of that; the
# requests and their results are identical, just evenly spaced.
_RATE_WINDOW = 30.0
_RATE_MAX = 45 if API_KEY else 4  # safety margin under NVD's 50 / 5
_MIN_INTERVAL = _RATE_WINDOW / _RATE_MAX
_rate_lock = threading.Lock()
_last_request = 0.0


def _throttle():
    """Block until at least ``_MIN_INTERVAL`` has elapsed since the prior request."""
    global _last_request
    with _rate_lock:
        wait = _last_request + _MIN_INTERVAL - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        _last_request = time.monotonic()


def _request_with_retry(url, params, headers=None, max_attempts=5, timeout=60):
    """Make a GET request with retry logic for transient failures.

    Retries on retryable HTTP statuses (429, 5xx) *and* on network-level errors
    (connection resets, timeouts, DNS failures) raised by ``requests`` before any
    response exists. NVD routinely closes the socket (WinError 10054 /
    ``ConnectionResetError``) when hit too fast; treating that as retryable instead
    of fatal keeps a transient reset from crashing the whole pipeline. Uses
    exponential backoff with jitter and respects the ``Retry-After`` header.
    """
    attempt = 0
    backoff = 1
    last_status = None
    while attempt < max_attempts:
        _throttle()
        try:
            response = requests.get(url, params=params, headers=headers, timeout=timeout)
        except requests.exceptions.RequestException as e:
            # Network-level failure (no response object) — retry with backoff.
            last_status = repr(e)
            delay = backoff
            logger.warning(
                "request failed (network error), attempt %d/%d: %s",
                attempt + 1, max_attempts, e,
            )
        else:
            status = response.status_code
            last_status = status
            if status == 200:
                return response.json()
            # Retryable statuses
            if status == 429:
                # Use Retry-After if present
                retry_after = response.headers.get("Retry-After")
                if retry_after:
                    try:
                        delay = int(retry_after)
                    except ValueError:
                        delay = backoff
                else:
                    delay = backoff
                logger.warning(
                    "rate limited (429), attempt %d/%d, backing off %ds",
                    attempt + 1, max_attempts, delay,
                )
            elif status in (500, 502, 503, 504):
                delay = backoff
                logger.warning(
                    "server error (%d), attempt %d/%d, backing off %ds",
                    status, attempt + 1, max_attempts, delay,
                )
            else:
                # Non-retryable error
                logger.error("non-retryable HTTP %d for %s", status, url)
                response.raise_for_status()
        # Apply jitter
        jitter = random.uniform(0.5, 1.5)
        time.sleep(delay * jitter)
        attempt += 1
        backoff *= 2
    # Exceeded retries
    logger.error("giving up after %d attempts, last status: %s", max_attempts, last_status)
    raise RuntimeError(
        f"Failed to fetch after {max_attempts} attempts, last status: {last_status}"
    )


# Unicode punctuation variants that NVD descriptions inherit from HTML/Word
# sources, folded to plain ASCII equivalents for downstream consistency.
_PUNCTUATION_TABLE = {
    0x2018: "'",   # left single quotation mark
    0x2019: "'",   # right single quotation mark
    0x201C: '"',   # left double quotation mark
    0x201D: '"',   # right double quotation mark
    0x2013: "-",   # en dash
    0x2014: "-",   # em dash
    0x2011: "-",   # non-breaking hyphen
    0x2026: "...",  # horizontal ellipsis
}


def _clean_description(text: str) -> str:
    """Normalize whitespace and punctuation artifacts from the NVD API's HTML-sourced text.

    The API returns descriptions with non-breaking spaces (U+00A0, U+202F),
    tabs, and newlines that originate from HTML formatting. These are replaced
    with regular spaces, zero-width non-joiners are removed, and runs of
    whitespace are collapsed to a single space. Unicode punctuation variants
    (smart quotes, en/em dashes, non-breaking hyphen, ellipsis) are folded to
    their plain ASCII equivalents.
    """
    # Replace non-breaking and narrow-no-break spaces with regular space
    text = text.replace(" ", " ").replace(" ", " ")
    # Remove zero-width non-joiner
    text = text.replace("‌", "")
    # Fold Unicode punctuation variants to ASCII
    text = text.translate(_PUNCTUATION_TABLE)
    # Replace newlines and tabs with a space
    text = text.replace("\n", " ").replace("\t", " ")
    # Collapse multiple consecutive spaces
    text = re.sub(r" {2,}", " ", text)
    return text.strip()


def fetch_published_cves(last_run):
    """Fetch CVEs published between last_run and now."""
    params = {
        "pubStartDate": last_run.isoformat(),
        "pubEndDate": datetime.now(timezone.utc).isoformat(),
        "resultsPerPage": 2000,  # NVD CVE API maximum; fewer round-trips = faster + fewer resets
        "startIndex": 0,
    }

    logger.info("fetching published CVEs since %s", last_run.isoformat())
    cves = []
    while True:
        response = _request_with_retry(
            API_URL, params, headers={"apiKey": API_KEY} if API_KEY else None
        )
        cves.extend(response.get("vulnerabilities", []) or [])

        total = response.get("totalResults", 0)
        logger.debug("published page @%d: %d/%d", params["startIndex"], len(cves), total)
        if params["startIndex"] + params["resultsPerPage"] >= total:
            break
        params["startIndex"] += params["resultsPerPage"]

    logger.info("fetched %d published CVEs", len(cves))
    return [_transform_cve(entry) for entry in cves if entry]


def fetch_modified_cves(last_run):
    """Fetch modified CVEs since last_run (CLAUDE.md #4.2)"""
    params = {
        "lastModStartDate": last_run.isoformat(),
        "lastModEndDate": datetime.now(timezone.utc).isoformat(),
        "resultsPerPage": 2000,  # NVD CVE API maximum; fewer round-trips = faster + fewer resets
        "startIndex": 0,
    }

    logger.info("fetching modified CVEs since %s", last_run.isoformat())
    cves = []
    while True:
        response = _request_with_retry(
            API_URL, params, headers={"apiKey": API_KEY} if API_KEY else None
        )
        cves.extend(response.get("vulnerabilities", []) or [])

        total = response.get("totalResults", 0)
        logger.debug("modified page @%d: %d/%d", params["startIndex"], len(cves), total)
        if params["startIndex"] + params["resultsPerPage"] >= total:
            break
        params["startIndex"] += params["resultsPerPage"]

    logger.info("fetched %d modified CVEs", len(cves))
    return [_transform_cve(entry) for entry in cves if entry]


def _transform_cve(entry):
    """Map a single NVD API vulnerability entry to the internal schema."""
    raw = entry["cve"]
    return {
        "cve_id": raw.get("id"),
        "descriptions": _clean_description(
            next(
                (d["value"] for d in raw.get("descriptions", []) if d.get("lang") == "en"),
                "",
            )
        ),
        "published": raw.get("published"),
        "last_modified": raw.get("lastModified"),
        "vuln_status": raw.get("vulnStatus"),
        "source_identifier": raw.get("sourceIdentifier"),
        "references": extract_references(raw.get("references", [])),
        "cwe": [
            {"cwe_id": desc["value"], "type": weakness.get("type")}
            for weakness in raw.get("weaknesses", [])
            for desc in weakness.get("description", [])
            if desc.get("lang") == "en" and desc.get("value", "").startswith("CWE-")
        ],
        "configurations": raw.get("configurations", []),
        "metrics": raw.get("metrics", {}),
    }
