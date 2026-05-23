import os
import requests

# from datetime import datetime
import dotenv

import time
import random
from datetime import datetime

# Load environment variables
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


def fetch_published_cves(last_run):
    """Fetch CVEs published between last_run and now."""
    params = {
        "pubStartDate": last_run.isoformat(),
        "pubEndDate": datetime.utcnow().isoformat(),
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

    # Convert NVD response format to internal schema
    transformed = []
    for entry in cves:
        if not entry:
            continue
        raw = entry["cve"]
        # Map fields
        transformed.append(
            {
                "cve_id": raw.get("id"),
                "description": next(
                    (
                        d["value"]
                        for d in raw.get("descriptions", [])
                        if d.get("lang") == "en"
                    ),
                    "",
                ),
                "published": raw.get("published"),
                "last_modified": raw.get("lastModified"),
                "configurations": raw.get("configurations", []),
            }
        )
    return transformed


def fetch_modified_cves(last_run):
    """Fetch modified CVEs since last_run (CLAUDE.md #4.2)"""
    params = {
        "lastModStartDate": last_run.isoformat(),
        "lastModEndDate": datetime.utcnow().isoformat(),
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

    # Convert NVD response format to internal schema
    transformed = []
    for entry in cves:
        if not entry:
            continue
        raw = entry["cve"]
        # Map fields
        transformed.append(
            {
                "cve_id": raw.get("id"),
                "description": next(
                    (
                        d["value"]
                        for d in raw.get("descriptions", [])
                        if d.get("lang") == "en"
                    ),
                    "",
                ),
                "published": raw.get("published"),
                "last_modified": raw.get("lastModified"),
                "configurations": raw.get("configurations", []),
            }
        )
    return transformed
