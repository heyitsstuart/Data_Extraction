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


# src/transform/merger.py
def merge_cve_records(cves):
    """Merge and deduplicate CVEs (CLAUDE.md #5)"""
    record_map = {}
    for cve in cves:
        cve_id = cve["cve_id"]
        # Keep modified version if exists
        if cve_id in record_map and "last_modified" in cve:
            if cve["last_modified"] > record_map[cve_id]["last_modified"]:
                record_map[cve_id] = cve
        elif cve_id not in record_map:
            record_map[cve_id] = cve
    return list(record_map.values())


# src/transform/cpe_extractor.py
def extract_cpes(cve):
    """Extract all vulnerable CPEs from CVE (CLAUDE.md #6)"""
    cpes = []
    try:
        nodes = cve.get("configurations", {}).get("nodes", [])
        for node in nodes:
            cpe_match = node.get("cpeMatch", {})
            if cpe_match.get("vulnerable", False):
                cpes.extend(cpe_match.get("cpeItems", []))
    except Exception as e:
        print(f"Error extracting CPEs: {e}")
    return cpes


def is_vulnerable(cpe):
    """Check if CPE is vulnerable"""
    return cpe.get("vulnerable", False)


# src/transform/normalizer.py
def normalize_cpe_string(cpe):
    """Normalize CPE string"""
    try:
        parts = cpe.split(":")
        normalized = {
            "part": "ANY" if parts[2] == "*" else parts[2],
            "vendor": parts[3] if parts[3] != "-" else "NA",
            "product": parts[4],
            "version": parts[5],
            "update": parts[6],
            "edition": parts[7],
            "target_software": parts[10].replace("_", " ") if parts[10] else "NA",
            "target_hardware": parts[11] if len(parts) > 11 else "NA",
        }
        # Special handling for asterisk and underscore
        for key in normalized:
            if normalized[key] == "_":
                normalized[key] = " "
            if normalized[key] == "-":
                normalized[key] = "NA"
        return normalized
    except Exception as e:
        print(f"Normalization error: {e}")
        return None
