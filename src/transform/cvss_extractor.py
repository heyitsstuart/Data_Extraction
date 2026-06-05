"""Multi-version CVSS extraction + the pure headline selector.

NVD exposes up to four CVSS metric arrays per CVE (``cvssMetricV40`` /
``cvssMetricV31`` / ``cvssMetricV30`` / ``cvssMetricV2``), each holding Primary
and/or Secondary scorer entries. ``extract_cvss`` flattens all of them into one
record per (version x scorer), folding the version-specific field names (v2's
``accessVector``/``accessComplexity``, v4's ``vuln*Impact``) into a single
canonical shape. Missing dimensions are ``None`` (NULL), never a sentinel.
"""

# NVD metric arrays, newest version first. Order here only affects output order.
_METRIC_KEYS = ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]

# Newer methodology wins when picking the headline; unknown versions sort lowest.
_VERSION_RANK = {"4.0": 4, "3.1": 3, "3.0": 2, "2.0": 1}


def _record(cve_id, entry):
    """Map one NVD metric entry to the canonical flat CVSS record."""
    data = entry.get("cvssData", {})
    return {
        "cve_id": cve_id,
        "cvss_version": data.get("version"),
        "source_type": entry.get("type"),
        "source_identifier": entry.get("source"),
        "vector_string": data.get("vectorString"),
        # v2 uses accessVector/accessComplexity; v3/v4 use attackVector/attackComplexity.
        "attack_vector": data.get("attackVector") or data.get("accessVector"),
        "attack_complexity": data.get("attackComplexity") or data.get("accessComplexity"),
        "privileges_required": data.get("privilegesRequired"),
        "user_interaction": data.get("userInteraction"),
        "scope": data.get("scope"),
        # v4 renames the impact metrics to vuln*Impact.
        "confidentiality_impact": data.get("confidentialityImpact")
        or data.get("vulnConfidentialityImpact"),
        "integrity_impact": data.get("integrityImpact") or data.get("vulnIntegrityImpact"),
        "availability_impact": data.get("availabilityImpact")
        or data.get("vulnAvailabilityImpact"),
        # v2 carries severity at the entry level; v3/v4 carry it inside cvssData.
        "base_severity": data.get("baseSeverity") or entry.get("baseSeverity"),
        "base_score": data.get("baseScore"),
        "exploitability_score": entry.get("exploitabilityScore"),
        "impact_score": entry.get("impactScore"),
    }


def extract_cvss(cve):
    """Return a list of CVSS records, one per (version x scorer), for a CVE.

    Empty when the CVE carries no CVSS metrics.
    """
    cve_id = cve.get("cve_id")
    metrics = cve.get("metrics", {}) or {}
    records = []
    for key in _METRIC_KEYS:
        for entry in metrics.get(key, []) or []:
            records.append(_record(cve_id, entry))
    return records


def select_headline_cvss(records):
    """Pure: pick the headline CVSS record from a CVE's list of records.

    The headline is the Primary scorer's record, preferring the newest version
    (v4.0 -> v3.1 -> v3.0 -> v2.0). Returns ``None`` when no Primary record
    exists (no fallback to Secondary). Mirrored in SQL when ``cve_fact`` folds in
    the headline measures (see ``src/load/schema.sql``).
    """
    primary = [r for r in records if r.get("source_type") == "Primary"]
    if not primary:
        return None
    return max(primary, key=lambda r: _VERSION_RANK.get(r.get("cvss_version"), 0))
