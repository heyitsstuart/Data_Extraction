"""Offline tests for the pipeline transform helpers.

Covers description normalization (``_clean_description``) and CPE
deduplication (``_build_cpe_records``). No network access required.
"""

from src.extract.cve_api import _clean_description
from src.pipeline.run_pipeline import _build_cpe_records


def _cve_with_criteria(*criteria):
    """Build a minimal NVD-v2-shaped CVE carrying the given CPE criteria strings."""
    return {
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {"vulnerable": True, "criteria": c} for c in criteria
                        ]
                    }
                ]
            }
        ]
    }


def test_clean_description_folds_unicode_punctuation():
    raw = "Use the “print command”—the user’s cert – fixed in 1.0…"
    assert _clean_description(raw) == 'Use the "print command"-the user\'s cert - fixed in 1.0...'


def test_clean_description_preserves_real_quotes():
    raw = 'The status was "Positively verified" before the check.'
    assert _clean_description(raw) == 'The status was "Positively verified" before the check.'


def test_clean_description_collapses_whitespace():
    assert _clean_description("a\tb\n\nc   d") == "a b c d"


def test_build_cpe_records_dedupes_identical_normalized_rows():
    # Two criteria that differ only in a field the normalizer drops (language)
    # collapse to one row; the distinct version is preserved.
    cve = _cve_with_criteria(
        "cpe:2.3:a:apache:syncope:*:*:*:*:*:*:*:*",
        "cpe:2.3:a:apache:syncope:*:*:*:en:*:*:*:*",
        "cpe:2.3:a:apache:syncope:4.1.0:*:*:*:*:*:*:*",
    )
    records = _build_cpe_records(cve, "CVE-2026-42782")

    assert len(records) == 2
    assert [r["version"] for r in records] == ["ANY", "4.1.0"]
    assert all(r["cve_id"] == "CVE-2026-42782" for r in records)


def test_build_cpe_records_empty_when_no_configurations():
    assert _build_cpe_records({}, "CVE-2026-0001") == []
