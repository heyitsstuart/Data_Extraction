"""FIRST.org EPSS (Exploit Prediction Scoring System) feed client (issue 002).

Fetches and parses the EPSS daily scores — a single bulk gzipped CSV
(``epss_scores-current.csv.gz``, one row per CVE: probability score + percentile). Like
the KEV client (issue 001) this is a *single bulk download*, so it reuses
``_request_with_retry`` (the shared exponential-backoff + Retry-After helper) but needs
**no** circuit breaker, and requires no API key. The feed URL is overridable via
``EPSS_FEED_URL``.

The one wrinkle versus KEV is the payload: EPSS ships gzipped CSV, not JSON, with a
leading comment header carrying the model version and snapshot date, e.g.::

    #model_version:v2023.03.01,score_date:2023-03-15T00:00:00+0000
    cve,epss,percentile
    CVE-2021-1234,0.000950,0.250000

So the client passes ``parse=lambda r: r.content`` to get the raw bytes, gunzips them,
pulls ``score_date`` out of the comment header (the same snapshot date for every row),
skips the column header, and yields ``{cve_id, epss_score, epss_percentile, score_date}``.

This module is pure HTTP + parsing (no persistence); the silver writer (which filters to
known CVEs) and the refresh orchestrator live alongside it.
"""

import csv
import gzip
import io
import os

import dotenv

from .cve_api import _request_with_retry
from ..logging_config import get_logger

dotenv.load_dotenv()

logger = get_logger(__name__)

EPSS_FEED_URL = os.getenv(
    "EPSS_FEED_URL", "https://epss.cyentia.com/epss_scores-current.csv.gz"
)


def _extract_score_date(fields):
    """Pull the ``score_date`` (date portion only) from a parsed comment-header row.

    The header line splits on commas into tokens like ``#model_version:v2023.03.01`` and
    ``score_date:2023-03-15T00:00:00+0000``; returns ``2023-03-15`` (the timestamp is
    truncated to a DATE), or ``None`` when no token carries it.
    """
    for token in fields:
        token = token.strip().lstrip("#")
        if token.startswith("score_date:"):
            value = token.split("score_date:", 1)[1].strip()
            return value.split("T", 1)[0] or None
    return None


def _parse_epss_csv(raw_bytes):
    """Gunzip + parse the EPSS CSV bytes into normalized per-CVE records.

    Comment lines (``#``) are scanned for the snapshot ``score_date``; the ``cve`` column
    header is skipped; each data row becomes ``{cve_id, epss_score, epss_percentile,
    score_date}``. Rows with non-numeric score/percentile are skipped (defensive).
    """
    text = gzip.decompress(raw_bytes).decode("utf-8")
    score_date = None
    out = []
    for fields in csv.reader(io.StringIO(text)):
        if not fields:
            continue
        first = fields[0].strip()
        if first.startswith("#"):
            score_date = _extract_score_date(fields) or score_date
            continue
        if first == "cve":  # the column header row
            continue
        if len(fields) < 3:
            continue
        cve_id = first
        try:
            epss_score = float(fields[1])
            epss_percentile = float(fields[2])
        except ValueError:
            continue
        out.append({
            "cve_id": cve_id,
            "epss_score": epss_score,
            "epss_percentile": epss_percentile,
            "score_date": score_date,
        })
    return out


def fetch_epss_scores():
    """Fetch the EPSS daily scores and return normalized per-CVE records.

    Single bulk gzipped-CSV download via the shared retry helper (no API key, no params);
    the raw bytes are gunzipped and parsed. An empty or header-only feed yields ``[]``.
    Each record is ``{cve_id, epss_score, epss_percentile, score_date}``.
    """
    raw = _request_with_retry(EPSS_FEED_URL, {}, parse=lambda r: r.content)
    records = _parse_epss_csv(raw)
    logger.info("epss feed: parsed %d score(s)", len(records))
    return records
