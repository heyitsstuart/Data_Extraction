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

    Deliberately NVD-pure (issue 158): a CVE that only a CNA or vendor has scored
    keeps a NULL headline here, and its score is surfaced separately by
    :func:`select_secondary_cvss` rather than promoted into this one. Folding the
    two together would silently restate every published severity number.
    """
    primary = [r for r in records if r.get("source_type") == "Primary"]
    if not primary:
        return None
    return max(primary, key=lambda r: _VERSION_RANK.get(r.get("cvss_version"), 0))


def select_secondary_cvss(records):
    """Pure: pick the representative Secondary (CNA / vendor) CVSS record (issue 158).

    Runs *alongside* the headline rather than as a fallback to it, so a CVE can
    report both "NVD says 9.8" and "the vendor says 9.9". Returns ``None`` when the
    CVE carries no Secondary record.

    Ordering, most significant first — every term is total, so the pick is stable
    across rebuilds (the warehouse is rebuilt from scratch each run):

    1. newest methodology (v4.0 -> v3.1 -> v3.0 -> v2.0),
    2. then the **highest** base score, since under-reporting risk is the worse
       error for a triage console (unscored records sort last),
    3. then ``source_identifier`` ascending, purely to break the remaining ties
       deterministically.

    Mirrored in SQL by the ``secondary_cvss`` build step in
    ``src/load/schema_silver.sql``.
    """
    secondary = [r for r in records if r.get("source_type") == "Secondary"]
    if not secondary:
        return None
    return sorted(
        secondary,
        key=lambda r: (
            -_VERSION_RANK.get(r.get("cvss_version"), 0),
            # None has no score to rank; 1.0 sorts after every negated real score.
            -r["base_score"] if r.get("base_score") is not None else 1.0,
            r.get("source_identifier") or "",
        ),
    )[0]
