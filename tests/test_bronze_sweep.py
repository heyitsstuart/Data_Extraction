"""Tests for the resumable, fault-tolerant bronze sweep (issue 002).

The sweep's collaborators are injected — a fake page iterator stands in for NVD, and
``sleep`` is a no-op — so every guarantee is asserted with no network and no
wall-clock: chunking, batch-granular cursor advance, resume-from-cursor, retry
storms, the circuit breaker, idempotent re-landing, and the pinned end bound.
"""

import glob
import gzip
import json
import os
from datetime import datetime, timezone

import pytest

from src.bronze import sweep
from src.bronze.sweep import run_sweep, CircuitOpen


def _raw_entry(cve_id, last_modified):
    return {"cve": {"id": cve_id, "lastModified": last_modified,
                    "published": "2024-01-01T00:00:00.000"}}


def _page(i):
    """Page i carries one entry whose date is 2026-06-(i+1), giving each page its own
    bronze partition so landed copies are countable per page."""
    return [_raw_entry(f"CVE-2026-{i:04d}", f"2026-06-{i + 1:02d}T00:00:00.000")]


def _count_in_partition(root, date):
    n = 0
    for path in glob.glob(os.path.join(root, "feed=modified", f"date={date}", "*.ndjson.gz")):
        with gzip.open(path, "rt", encoding="utf-8") as f:
            n += sum(1 for line in f if line.strip())
    return n


def _make_factory(num_pages, *, fail_at=None, fail_times=0, record=None):
    """A fake NVD page iterator over ``num_pages`` pages.

    ``page_index`` is treated as a page ordinal (the sweep only cares that
    ``next_index >= total`` ends the chunk). It yields from ``start_index`` onward so
    a resumed call lands only the remaining pages. When ``fail_at`` is set it raises
    ``RuntimeError`` (an exhausted per-request budget) the first ``fail_times`` times
    that page is reached.
    """
    state = {"fails_remaining": fail_times}

    def factory(start, end, start_index):
        if record is not None:
            record.append((start, end, start_index))
        for i in range(start_index, num_pages):
            if i == fail_at and state["fails_remaining"] > 0:
                state["fails_remaining"] -= 1
                raise RuntimeError(f"NVD 503 storm at page {i}")
            yield _page(i), i + 1, num_pages

    return factory


_NOOP = lambda *a, **k: None
D0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
# A 31-day window => a single chunk, so the window-ignoring fake factory's pages are
# swept exactly once (multi-chunk behaviour is covered by the chunking test).
D_END = datetime(2026, 2, 1, tzinfo=timezone.utc)


# --- window chunking --------------------------------------------------------------

def test_window_split_into_chunks_no_larger_than_120_days(tmp_path):
    calls = []
    # An empty-but-terminal page per chunk lets each chunk complete immediately.
    def factory(start, end, start_index):
        calls.append((start, end))
        yield [], 0, 0  # next_index(0) >= total(0): at_end

    end = D0.replace(year=2026, month=9, day=1)  # 243-day window
    run_sweep("modified", D0, end, bronze_root=str(tmp_path),
              iter_factory=factory, sleep=_NOOP)

    assert len(calls) == 3  # 120 + 120 + 3 days
    for start, chunk_end in calls:
        assert (chunk_end - start).days <= 120
    # chunks are contiguous and cover the whole window
    assert calls[0][0] == D0
    assert calls[-1][1] == end
    for (_, prev_end), (next_start, _) in zip(calls, calls[1:]):
        assert next_start == prev_end


# --- batch-granular cursor advance + idempotent re-land ---------------------------

def test_cursor_advances_per_batch_and_relands_partial_batch_idempotently(tmp_path):
    root = str(tmp_path)
    cursor = os.path.join(root, "c.json")
    # 4 pages, batch of 3; page 2 fails once -> the first batch (pages 0,1 already
    # landed) is re-driven from the unadvanced cursor, re-landing 0 and 1.
    factory = _make_factory(4, fail_at=2, fail_times=1)
    run_sweep("modified", D0, D_END, bronze_root=root, cursor_path=cursor,
              iter_factory=factory, page_batch=3, breaker_threshold=5, sleep=_NOOP)

    # pages 0 and 1 landed twice (cursor had not advanced past the incomplete batch);
    # pages 2 and 3 landed once. No data lost, overlap is additive not corrupting.
    assert _count_in_partition(root, "2026-06-01") == 2  # page 0
    assert _count_in_partition(root, "2026-06-02") == 2  # page 1
    assert _count_in_partition(root, "2026-06-03") == 1  # page 2
    assert _count_in_partition(root, "2026-06-04") == 1  # page 3
    assert not os.path.exists(cursor)  # cleared once the window is fully swept


# --- resume from cursor -----------------------------------------------------------

def test_interrupted_sweep_resumes_only_remaining_pages(tmp_path):
    root = str(tmp_path)
    cursor = os.path.join(root, "c.json")

    # First run: page 2 fails persistently -> breaker trips after landing 0 and 1.
    run1 = _make_factory(4, fail_at=2, fail_times=99)
    with pytest.raises(CircuitOpen):
        run_sweep("modified", D0, D_END, bronze_root=root, cursor_path=cursor,
                  iter_factory=run1, page_batch=1, breaker_threshold=3, sleep=_NOOP)

    assert json.load(open(cursor))["page_index"] == 2  # progress preserved
    assert _count_in_partition(root, "2026-06-03") == 0  # page 2 never landed

    # Second run resumes; a now-healthy NVD lands only the remaining pages 2 and 3.
    record = []
    run2 = _make_factory(4, record=record)
    run_sweep("modified", D0, D_END, bronze_root=root, cursor_path=cursor,
              iter_factory=run2, page_batch=1, breaker_threshold=3, sleep=_NOOP)

    assert record[0][2] == 2  # resumed at the persisted index, not from zero
    assert _count_in_partition(root, "2026-06-01") == 1  # page 0 not re-fetched
    assert _count_in_partition(root, "2026-06-03") == 1  # page 2 now landed
    assert _count_in_partition(root, "2026-06-04") == 1  # page 3 now landed
    assert not os.path.exists(cursor)


# --- transient-failure storm rides through ----------------------------------------

def test_retry_storm_eventually_lands_all_pages(tmp_path):
    root = str(tmp_path)
    # Page 1 throws twice (below the breaker threshold) then succeeds.
    factory = _make_factory(3, fail_at=1, fail_times=2)
    run_sweep("modified", D0, D_END, bronze_root=root, cursor_path=os.path.join(root, "c.json"),
              iter_factory=factory, page_batch=1, breaker_threshold=5, sleep=_NOOP)

    for i, date in enumerate(("2026-06-01", "2026-06-02", "2026-06-03")):
        assert _count_in_partition(root, date) == 1  # every page landed exactly once


# --- circuit breaker --------------------------------------------------------------

def test_circuit_breaker_trips_cleanly_and_preserves_progress(tmp_path):
    root = str(tmp_path)
    cursor = os.path.join(root, "c.json")
    factory = _make_factory(3, fail_at=1, fail_times=99)  # NVD never recovers at page 1

    with pytest.raises(CircuitOpen):
        run_sweep("modified", D0, D_END, bronze_root=root, cursor_path=cursor,
                  iter_factory=factory, page_batch=1, breaker_threshold=3, sleep=_NOOP)

    assert _count_in_partition(root, "2026-06-01") == 1  # page 0 landed before the trip
    assert _count_in_partition(root, "2026-06-02") == 0  # page 1 never landed
    assert json.load(open(cursor))["page_index"] == 1  # resumable position preserved


# --- pinned end bound -------------------------------------------------------------

def test_end_bound_is_pinned_across_resumes(tmp_path):
    root = str(tmp_path)
    cursor = os.path.join(root, "c.json")
    end1 = datetime(2026, 1, 11, tzinfo=timezone.utc)  # 10-day window -> single chunk

    # First run trips the breaker after landing page 0, persisting the cursor.
    run1 = _make_factory(2, fail_at=1, fail_times=99)
    with pytest.raises(CircuitOpen):
        run_sweep("modified", D0, end1, bronze_root=root, cursor_path=cursor,
                  iter_factory=run1, page_batch=1, breaker_threshold=2, sleep=_NOOP)

    # Resume with a wildly different `end` (as "now" would drift). The sweep must keep
    # the pinned end bound from the cursor so startIndex paging stays stable.
    record = []
    run2 = _make_factory(2, record=record)
    drifted_end = datetime(2099, 1, 1, tzinfo=timezone.utc)
    run_sweep("modified", D0, drifted_end, bronze_root=root, cursor_path=cursor,
              iter_factory=run2, page_batch=1, breaker_threshold=2, sleep=_NOOP)

    _start, used_end, start_index = record[0]
    assert used_end == end1            # pinned, NOT the drifted end
    assert start_index == 1            # resumed from the cursor


def test_unknown_feed_rejected(tmp_path):
    with pytest.raises(ValueError):
        run_sweep("nonsense", D0, bronze_root=str(tmp_path))
