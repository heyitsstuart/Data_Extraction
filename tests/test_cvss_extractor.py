"""Tests for the multi-version CVSS extractor and the pure headline selector.

The extractor emits one record per (CVSS version x scorer type) carrying the full
vector, the categorical metrics, severity and the three scores. The headline
selector is a pure function choosing the Primary / newest-version record.
"""

from src.transform.cvss_extractor import (
    extract_cvss,
    select_headline_cvss,
    select_secondary_cvss,
)


def _entry(version, scorer, source, vector, score, severity, **cvss):
    """Build one NVD metric entry with cvssData + entry-level score fields."""
    data = {"version": version, "vectorString": vector, "baseScore": score}
    data.update(cvss)
    entry = {"source": source, "type": scorer, "cvssData": data,
             "exploitabilityScore": 2.8, "impactScore": 5.9}
    # v3.x / v4.0 carry baseSeverity inside cvssData; v2.0 at the entry level.
    if version == "2.0":
        entry["baseSeverity"] = severity
    else:
        data["baseSeverity"] = severity
    return entry


def _cve(metrics):
    return {"cve_id": "CVE-2024-0001", "metrics": metrics}


def test_extracts_one_record_per_version_and_scorer():
    cve = _cve({
        "cvssMetricV31": [
            _entry("3.1", "Primary", "nvd@nist.gov",
                   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "CRITICAL",
                   attackVector="NETWORK", attackComplexity="LOW",
                   privilegesRequired="NONE", userInteraction="NONE", scope="UNCHANGED",
                   confidentialityImpact="HIGH", integrityImpact="HIGH",
                   availabilityImpact="HIGH"),
            _entry("3.1", "Secondary", "vendor@example.com",
                   "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", 5.0, "MEDIUM",
                   attackVector="NETWORK", attackComplexity="HIGH",
                   privilegesRequired="NONE", userInteraction="REQUIRED", scope="UNCHANGED",
                   confidentialityImpact="LOW", integrityImpact="LOW",
                   availabilityImpact="NONE"),
        ],
        "cvssMetricV2": [
            _entry("2.0", "Primary", "nvd@nist.gov",
                   "AV:N/AC:L/Au:N/C:N/I:P/A:N", 5.0, "MEDIUM",
                   accessVector="NETWORK", accessComplexity="LOW", authentication="NONE",
                   confidentialityImpact="NONE", integrityImpact="PARTIAL",
                   availabilityImpact="NONE"),
        ],
    })
    records = extract_cvss(cve)
    assert len(records) == 3
    keys = sorted((r["cvss_version"], r["source_type"]) for r in records)
    assert keys == [("2.0", "Primary"), ("3.1", "Primary"), ("3.1", "Secondary")]
    assert all(r["cve_id"] == "CVE-2024-0001" for r in records)


def test_v31_record_carries_full_field_set():
    cve = _cve({"cvssMetricV31": [
        _entry("3.1", "Primary", "nvd@nist.gov",
               "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "CRITICAL",
               attackVector="NETWORK", attackComplexity="LOW",
               privilegesRequired="NONE", userInteraction="NONE", scope="UNCHANGED",
               confidentialityImpact="HIGH", integrityImpact="HIGH",
               availabilityImpact="HIGH"),
    ]})
    r = extract_cvss(cve)[0]
    assert r == {
        "cve_id": "CVE-2024-0001",
        "cvss_version": "3.1",
        "source_type": "Primary",
        "source_identifier": "nvd@nist.gov",
        "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "attack_vector": "NETWORK",
        "attack_complexity": "LOW",
        "privileges_required": "NONE",
        "user_interaction": "NONE",
        "scope": "UNCHANGED",
        "confidentiality_impact": "HIGH",
        "integrity_impact": "HIGH",
        "availability_impact": "HIGH",
        "base_severity": "CRITICAL",
        "base_score": 9.8,
        "exploitability_score": 2.8,
        "impact_score": 5.9,
    }


def test_v2_maps_legacy_field_names_and_entry_severity():
    cve = _cve({"cvssMetricV2": [
        _entry("2.0", "Primary", "nvd@nist.gov",
               "AV:N/AC:L/Au:N/C:N/I:P/A:N", 5.0, "MEDIUM",
               accessVector="NETWORK", accessComplexity="LOW", authentication="NONE",
               confidentialityImpact="NONE", integrityImpact="PARTIAL",
               availabilityImpact="NONE"),
    ]})
    r = extract_cvss(cve)[0]
    # v2 legacy names fold into the canonical attack_vector / attack_complexity.
    assert r["attack_vector"] == "NETWORK"
    assert r["attack_complexity"] == "LOW"
    assert r["base_severity"] == "MEDIUM"  # severity comes from the entry level in v2
    # Dimensions v2 does not carry are NULL, not sentinels.
    assert r["privileges_required"] is None
    assert r["user_interaction"] is None
    assert r["scope"] is None


def test_no_metrics_returns_empty_list():
    assert extract_cvss({"cve_id": "CVE-2024-0001", "metrics": {}}) == []
    assert extract_cvss({"cve_id": "CVE-2024-0001"}) == []


# ---- headline selector (pure function) ----

def _rec(version, scorer, score):
    return {"cvss_version": version, "source_type": scorer, "base_score": score}


def test_selector_prefers_primary_over_secondary():
    records = [_rec("3.1", "Secondary", 9.9), _rec("3.1", "Primary", 7.5)]
    assert select_headline_cvss(records)["base_score"] == 7.5


def test_selector_prefers_newest_primary_version():
    records = [
        _rec("2.0", "Primary", 10.0),
        _rec("3.0", "Primary", 8.0),
        _rec("3.1", "Primary", 7.5),
    ]
    # v4.0 -> v3.1 -> v3.0 -> v2.0: newest Primary wins even with a lower score.
    assert select_headline_cvss(records)["cvss_version"] == "3.1"
    records.append(_rec("4.0", "Primary", 6.0))
    assert select_headline_cvss(records)["cvss_version"] == "4.0"


def test_selector_returns_none_when_no_primary():
    records = [_rec("3.1", "Secondary", 9.9), _rec("2.0", "Secondary", 10.0)]
    assert select_headline_cvss(records) is None


def test_selector_returns_none_for_empty():
    assert select_headline_cvss([]) is None


# ---- secondary selector (pure function, issue 158) ----

def _sec(version, scorer, score, source="a@x.com"):
    return {"cvss_version": version, "source_type": scorer, "base_score": score,
            "source_identifier": source}


def test_secondary_selector_ignores_primary_records():
    # It runs ALONGSIDE the headline, so it must never reach for a Primary row -- otherwise
    # a CVE would report NVD's score as though a CNA had given it.
    records = [_sec("3.1", "Primary", 7.5), _sec("3.1", "Secondary", 9.9)]
    assert select_secondary_cvss(records)["base_score"] == 9.9
    assert select_secondary_cvss([_sec("3.1", "Primary", 7.5)]) is None
    assert select_secondary_cvss([]) is None


def test_secondary_selector_prefers_newest_version():
    records = [_sec("2.0", "Secondary", 10.0), _sec("3.0", "Secondary", 8.0),
               _sec("3.1", "Secondary", 7.5)]
    assert select_secondary_cvss(records)["cvss_version"] == "3.1"
    records.append(_sec("4.0", "Secondary", 6.0))
    assert select_secondary_cvss(records)["cvss_version"] == "4.0"


def test_secondary_selector_breaks_version_ties_on_the_higher_score():
    # Two CNAs, same methodology, different verdicts: the harsher one is surfaced, because
    # under-reporting risk is the worse error on a triage console.
    records = [_sec("3.1", "Secondary", 5.4, "quiet@x.com"),
               _sec("3.1", "Secondary", 9.1, "loud@y.com")]
    assert select_secondary_cvss(records)["source_identifier"] == "loud@y.com"


def test_secondary_selector_is_deterministic_on_a_full_tie():
    # Same version AND same score -> source_identifier decides, so a rebuild of the same
    # silver never flips the reported scorer.
    records = [_sec("3.1", "Secondary", 7.0, "zeta@x.com"),
               _sec("3.1", "Secondary", 7.0, "alpha@x.com")]
    assert select_secondary_cvss(records)["source_identifier"] == "alpha@x.com"
    assert select_secondary_cvss(list(reversed(records)))["source_identifier"] == "alpha@x.com"


def test_secondary_selector_sorts_unscored_records_last():
    # A vector-only Secondary row (no base score) must not win over one that has a score.
    records = [_sec("3.1", "Secondary", None, "a@x.com"),
               _sec("3.1", "Secondary", 4.2, "b@x.com")]
    assert select_secondary_cvss(records)["base_score"] == 4.2
    # ...but it is still returned when it is all there is (never a crash on None).
    assert select_secondary_cvss(
        [_sec("3.1", "Secondary", None, "a@x.com")])["source_identifier"] == "a@x.com"
