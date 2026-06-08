import os
import re
import requests

import dotenv

import time
import random
from datetime import datetime, timezone

from ..transform.reference_extractor import extract_references

dotenv.load_dotenv()

API_URL = os.getenv("NVD_API_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0")
API_KEY = os.getenv("NVD_API_KEY", "")


def _request_with_retry(url, params, headers=None, max_attempts=5):
    """Make a GET request with retry logic for 429 and 5xx errors.
    Implements exponential backoff with jitter and respects Retry-After header.
    """
    attempt = 0
    backoff = 1
    while attempt < max_attempts:
        response = requests.get(url, params=params, headers=headers)
        status = response.status_code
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
        elif status in (500, 502, 503, 504):
            delay = backoff
        else:
            # Non-retryable error
            response.raise_for_status()
        # Apply jitter
        jitter = random.uniform(0.5, 1.5)
        time.sleep(delay * jitter)
        attempt += 1
        backoff *= 2
    # Exceeded retries
    raise RuntimeError(
        f"Failed to fetch after {max_attempts} attempts, last status: {status}"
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
        "resultsPerPage": 50,
        "startIndex": 0,
    }

    cves = []
    while True:
        response = _request_with_retry(
            API_URL, params, headers={"apiKey": API_KEY} if API_KEY else None
        )
        cves.extend(response.get("vulnerabilities", []) or [])

        total = response.get("totalResults", 0)
        if params["startIndex"] + params["resultsPerPage"] >= total:
            break
        params["startIndex"] += params["resultsPerPage"]

    return [_transform_cve(entry) for entry in cves if entry]


def fetch_modified_cves(last_run):
    """Fetch modified CVEs since last_run (CLAUDE.md #4.2)"""
    params = {
        "lastModStartDate": last_run.isoformat(),
        "lastModEndDate": datetime.now(timezone.utc).isoformat(),
        "resultsPerPage": 50,
        "startIndex": 0,
    }

    cves = []
    while True:
        response = _request_with_retry(
            API_URL, params, headers={"apiKey": API_KEY} if API_KEY else None
        )
        cves.extend(response.get("vulnerabilities", []) or [])

        total = response.get("totalResults", 0)
        if params["startIndex"] + params["resultsPerPage"] >= total:
            break
        params["startIndex"] += params["resultsPerPage"]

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
