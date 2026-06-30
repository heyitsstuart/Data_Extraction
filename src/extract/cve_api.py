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

# NVD CVE API maximum page size; fewer round-trips = faster + fewer resets.
RESULTS_PER_PAGE = 2000

# Retry/backoff defaults (overridable via env). NVD's modified feed is large and
# the service throws frequent transient 503s / read-timeouts, so the per-request
# budget is generous and the exponential backoff is capped so a long retry chain
# never runs away. Exhausting these still aborts the page — but the caller's
# fetch-state cursor makes that resumable instead of restart-from-zero.
DEFAULT_MAX_ATTEMPTS = int(os.getenv("NVD_MAX_ATTEMPTS", "8"))
DEFAULT_TIMEOUT = int(os.getenv("NVD_TIMEOUT", "90"))
BACKOFF_CAP = int(os.getenv("NVD_BACKOFF_CAP", "60"))


def _throttle():
    """Block until at least ``_MIN_INTERVAL`` has elapsed since the prior request."""
    global _last_request
    with _rate_lock:
        wait = _last_request + _MIN_INTERVAL - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        _last_request = time.monotonic()


def _request_with_retry(url, params, headers=None, max_attempts=DEFAULT_MAX_ATTEMPTS,
                        timeout=DEFAULT_TIMEOUT, parse=None):
    """Make a GET request with retry logic for transient failures.

    Retries on retryable HTTP statuses (429, 5xx) *and* on network-level errors
    (connection resets, timeouts, DNS failures) raised by ``requests`` before any
    response exists. NVD routinely closes the socket (WinError 10054 /
    ``ConnectionResetError``) when hit too fast; treating that as retryable instead
    of fatal keeps a transient reset from crashing the whole pipeline. Uses
    exponential backoff with jitter and respects the ``Retry-After`` header.

    On a 200 the response is handed to ``parse`` and its result returned; ``parse``
    defaults to ``response.json()`` (what the NVD JSON APIs need). Non-JSON feeds (e.g.
    the gzipped EPSS CSV) pass ``parse=lambda r: r.content`` to get the raw bytes while
    still reusing this backoff/Retry-After logic.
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
                return response.json() if parse is None else parse(response)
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
        # Apply jitter, capping the delay so a long retry chain never runs away.
        jitter = random.uniform(0.5, 1.5)
        time.sleep(min(delay, BACKOFF_CAP) * jitter)
        attempt += 1
        backoff = min(backoff * 2, BACKOFF_CAP)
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


def _iter_pages(start_param, end_param, start, end, label, start_index=0):
    """Yield ``(raw_entries, next_index, total)`` for each page of an NVD window.

    The fetch layer is deliberately transform-free: it yields the **raw** NVD
    vulnerability envelopes verbatim (each a ``{"cve": {...}}`` dict exactly as NVD
    returned it), so bronze can land them untouched and ``_transform_cve`` is a
    separate, independently-testable stage downstream. Callers that want the legacy
    internal schema apply ``_transform_cve`` themselves at their consumption point.

    The ``end`` bound is pinned by the caller and passed through unchanged across a
    resumed sequence, so NVD's ``startIndex`` paging stays stable (a moving
    ``end`` would shift ``totalResults`` and drift the cursor). ``start_index`` lets
    a caller resume mid-feed from a persisted cursor instead of restarting at 0.
    Pagination state lives only in the loop; the caller is responsible for
    persisting ``next_index`` once it has durably consumed the yielded page.
    """
    params = {
        start_param: start.isoformat(),
        end_param: end.isoformat(),
        "resultsPerPage": RESULTS_PER_PAGE,
        "startIndex": start_index,
    }
    headers = {"apiKey": API_KEY} if API_KEY else None
    logger.info(
        "fetching %s CVEs %s..%s from index %d",
        label, start.isoformat(), end.isoformat(), start_index,
    )
    while True:
        response = _request_with_retry(API_URL, params, headers=headers)
        vulns = response.get("vulnerabilities", []) or []
        total = response.get("totalResults", 0)
        next_index = params["startIndex"] + RESULTS_PER_PAGE
        logger.debug(
            "%s page @%d: %d/%d", label, params["startIndex"], min(next_index, total), total
        )
        yield [entry for entry in vulns if entry], next_index, total
        if next_index >= total:
            break
        params["startIndex"] = next_index


def iter_published_pages(start, end, start_index=0):
    """Resumable page iterator over raw CVEs published in ``[start, end]``."""
    return _iter_pages("pubStartDate", "pubEndDate", start, end, "published", start_index)


def iter_modified_pages(start, end, start_index=0):
    """Resumable page iterator over raw CVEs last-modified in ``[start, end]``."""
    return _iter_pages("lastModStartDate", "lastModEndDate", start, end, "modified", start_index)


def fetch_published_cves(last_run, end=None):
    """Fetch all CVEs published between ``last_run`` and ``end`` (default: now).

    Convenience wrapper that fully drains :func:`iter_published_pages` into a list.
    Because the page iterator now yields raw envelopes, this applies
    :func:`_transform_cve` itself so callers that want the legacy internal schema
    (e.g. the CPE-dictionary backfill) keep their existing contract. The resumable
    pipeline drives the page iterator directly; this stays for callers/tests that
    want the whole window, transformed, in one call.
    """
    end = end or datetime.now(timezone.utc)
    cves = [_transform_cve(entry)
            for page, _next, _total in iter_published_pages(last_run, end) for entry in page]
    logger.info("fetched %d published CVEs", len(cves))
    return cves


def fetch_modified_cves(last_run, end=None):
    """Fetch all CVEs modified between ``last_run`` and ``end`` (default: now), transformed."""
    end = end or datetime.now(timezone.utc)
    cves = [_transform_cve(entry)
            for page, _next, _total in iter_modified_pages(last_run, end) for entry in page]
    logger.info("fetched %d modified CVEs", len(cves))
    return cves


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
