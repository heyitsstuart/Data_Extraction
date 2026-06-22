"""Tests for the bronze raw-landing slice (issue 001).

Covers the two guarantees this slice makes, with no network and no real clock:

* the fetch layer yields **raw** NVD envelopes (transform split out of the page path);
* the bronze sink lands those envelopes verbatim into atomic, feed/date-partitioned
  compressed NDJSON, streamed page-by-page with a minimal cursor.
"""

import glob
import gzip
import json
import os
from datetime import datetime, timezone

from unittest.mock import patch

from src.extract import cve_api
from src.extract.cve_api import iter_modified_pages
from src.bronze.landing import land_raw_entries, land_feed


def _raw_entry(cve_id, *, last_modified="2026-06-01T00:00:00.000",
               published="2024-01-01T00:00:00.000", **extra):
    """A raw NVD-v2 vulnerability envelope, exactly as the API nests it under "cve"."""
    cve = {
        "id": cve_id,
        "published": published,
        "lastModified": last_modified,
        "vulnStatus": "Analyzed",
        "sourceIdentifier": "nvd@nist.gov",
        "descriptions": [{"lang": "en", "value": "a flaw"}],
        "configurations": [
            {"nodes": [{"cpeMatch": [
                {"vulnerable": True,
                 "criteria": "cpe:2.3:a:apache:syncope:*:*:*:*:*:*:*:*"}
            ]}]}
        ],
        "metrics": {},
    }
    cve.update(extra)
    return {"cve": cve}


def _read_partition(root, feed, date):
    """Read back every entry landed under one feed/date partition, in file order."""
    entries = []
    for path in sorted(glob.glob(os.path.join(root, f"feed={feed}", f"date={date}", "*.ndjson.gz"))):
        with gzip.open(path, "rt", encoding="utf-8") as f:
            entries.extend(json.loads(line) for line in f if line.strip())
    return entries


# --- fetch path now yields raw envelopes -----------------------------------------

def test_iter_pages_yields_raw_envelopes_not_transformed():
    entry = _raw_entry("CVE-2024-1000")
    response = {"vulnerabilities": [entry], "totalResults": 1}

    with patch.object(cve_api, "_request_with_retry", return_value=response):
        pages = list(iter_modified_pages(
            datetime(2024, 1, 1, tzinfo=timezone.utc),
            datetime(2024, 2, 1, tzinfo=timezone.utc),
        ))

    [(raw_entries, next_index, total)] = pages
    assert total == 1
    # The yielded page is the raw envelope verbatim — not the internal schema.
    assert raw_entries == [entry]
    assert raw_entries[0]["cve"]["id"] == "CVE-2024-1000"
    assert "cve_id" not in raw_entries[0]  # transformed shape must NOT leak in


# --- bronze landing ---------------------------------------------------------------

def test_land_raw_entries_partitions_by_feed_and_date(tmp_path):
    root = str(tmp_path)
    entries = [
        _raw_entry("CVE-2026-0001", last_modified="2026-06-01T10:00:00.000"),
        _raw_entry("CVE-2026-0002", last_modified="2026-06-02T11:00:00.000"),
    ]
    written = land_raw_entries(entries, "modified", bronze_root=root)

    assert len(written) == 2  # one part file per distinct date
    assert os.path.isdir(os.path.join(root, "feed=modified", "date=2026-06-01"))
    assert os.path.isdir(os.path.join(root, "feed=modified", "date=2026-06-02"))
    assert _read_partition(root, "modified", "2026-06-01") == [entries[0]]
    assert _read_partition(root, "modified", "2026-06-02") == [entries[1]]


def test_published_feed_partitions_on_published_date(tmp_path):
    root = str(tmp_path)
    entry = _raw_entry("CVE-2026-0003", published="2020-05-05T00:00:00.000",
                       last_modified="2026-06-01T00:00:00.000")
    land_raw_entries([entry], "published", bronze_root=root)
    # published feed partitions on the publication date, not last-modified.
    assert _read_partition(root, "published", "2020-05-05") == [entry]


def test_land_raw_entries_preserves_payload_verbatim(tmp_path):
    root = str(tmp_path)
    # Carry fields the transform would drop/rewrite: the raw CPE ``criteria`` and an
    # unknown future field. Bronze must keep both untouched.
    entry = _raw_entry("CVE-2026-0009")
    entry["cve"]["some_future_field"] = {"nested": [1, 2, 3]}

    land_raw_entries([entry], "modified", bronze_root=root)
    [landed] = _read_partition(root, "modified", "2026-06-01")

    assert landed == entry  # byte-for-byte round trip, nothing dropped or cleaned
    assert landed["cve"]["configurations"][0]["nodes"][0]["cpeMatch"][0]["criteria"] == \
        "cpe:2.3:a:apache:syncope:*:*:*:*:*:*:*:*"
    assert landed["cve"]["some_future_field"] == {"nested": [1, 2, 3]}


def test_landing_is_atomic_no_temp_files_left(tmp_path):
    root = str(tmp_path)
    land_raw_entries([_raw_entry("CVE-2026-0010")], "modified", bronze_root=root)
    # An interrupted write would leave a .tmp; a completed atomic write leaves none.
    assert glob.glob(os.path.join(root, "**", "*.tmp"), recursive=True) == []


def test_relanding_overlapping_page_is_additive_not_corrupting(tmp_path):
    root = str(tmp_path)
    entry = _raw_entry("CVE-2026-0011")
    land_raw_entries([entry], "modified", bronze_root=root)
    land_raw_entries([entry], "modified", bronze_root=root)  # resume re-lands the page
    # Re-landing never mutates an existing part; it adds another. Bronze stays readable
    # (downstream silver dedupes by natural key); the raw payload is intact either way.
    landed = _read_partition(root, "modified", "2026-06-01")
    assert landed == [entry, entry]


# --- streaming sweep with a minimal cursor ----------------------------------------

def test_land_feed_streams_pages_and_persists_cursor(tmp_path):
    root = str(tmp_path / "bronze")
    cursor = str(tmp_path / "bronze_cursor.json")

    page1 = [_raw_entry("CVE-2026-0100", last_modified="2026-06-01T00:00:00.000")]
    page2 = [_raw_entry("CVE-2026-0200", last_modified="2026-06-02T00:00:00.000")]

    landed_at_request = []

    def fake_iter_pages(start, end, start_index):
        # Two pages; assert each is landed before the next is yielded (streamed).
        yield page1, 1, 2
        landed_at_request.append(_read_partition(root, "modified", "2026-06-01"))
        yield page2, 2, 2

    pages = land_feed(fake_iter_pages, None, None, "modified",
                      bronze_root=root, cursor_path=cursor)

    assert pages == 2
    # page1 was already on disk by the time page2 was requested (memory-flat streaming)
    assert landed_at_request == [page1]
    assert _read_partition(root, "modified", "2026-06-01") == page1
    assert _read_partition(root, "modified", "2026-06-02") == page2
    # the minimal cursor records the final position
    with open(cursor) as f:
        assert json.load(f) == {"feed": "modified", "next_index": 2, "total": 2}


def test_land_feed_small_window_end_to_end(tmp_path):
    """A small mocked window lands the expected raw NDJSON, verifiable by inspection."""
    root = str(tmp_path)
    entry = _raw_entry("CVE-2026-0300", last_modified="2026-06-03T00:00:00.000")
    response = {"vulnerabilities": [entry], "totalResults": 1}

    with patch.object(cve_api, "_request_with_retry", return_value=response):
        pages = land_feed(
            iter_modified_pages,
            datetime(2026, 6, 1, tzinfo=timezone.utc),
            datetime(2026, 6, 4, tzinfo=timezone.utc),
            "modified",
            bronze_root=root,
        )

    assert pages == 1
    assert _read_partition(root, "modified", "2026-06-03") == [entry]
