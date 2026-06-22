"""Bronze landing sink — the immutable raw tier.

Appends raw NVD vulnerability envelopes *verbatim* to compressed NDJSON on disk,
partitioned by feed (published / modified) and date. Bronze is the replay log and
audit trail: nothing here is ever transformed, cleaned, or field-dropped, so silver
can always be rebuilt from it with zero API calls and the raw CPE ``criteria``
strings live here forever.

This is the thin slice (issue 001): a transform-free landing step with atomic writes
and a minimal page cursor, streamed straight to disk. Full window chunking, the
circuit breaker, and rich resumability arrive in slice 002.

Design notes
------------
* **Append-only, never mutated.** Each landing call writes *new* part files; existing
  files are never opened for modification. Re-landing an overlapping page therefore
  cannot corrupt bronze — it just adds another part, and downstream silver dedupes by
  natural key.
* **Atomic.** A part is written to a ``.tmp`` sibling and ``os.replace``-d into place,
  so an interrupted write never leaves a torn/half-written ``.ndjson.gz`` readable.
* **Streamed.** :func:`land_feed` lands one page at a time and advances its cursor,
  so the whole window is never materialized in memory.
"""

import gzip
import json
import os
import uuid
from datetime import datetime

from ..config.config import BRONZE_DIR
from ..logging_config import get_logger

logger = get_logger(__name__)

# The per-feed date field bronze partitions on: the published feed groups by the
# CVE's publication date, the modified feed by its last-modified date.
_FEED_DATE_FIELD = {"published": "published", "modified": "lastModified"}


def _entry_date(entry, feed):
    """Return the ``YYYY-MM-DD`` partition date for a raw envelope, or ``"unknown"``.

    This only *reads* the envelope to route it to a partition; the payload itself is
    still written byte-for-byte, so partitioning is not a transformation.
    """
    field = _FEED_DATE_FIELD.get(feed, "lastModified")
    ts = (entry.get("cve") or {}).get(field)
    if ts:
        try:
            return datetime.fromisoformat(ts.replace("Z", "+00:00")).date().isoformat()
        except ValueError:
            pass
    return "unknown"


def _partition_dir(bronze_root, feed, date):
    """Hive-style partition path: ``<root>/feed=<feed>/date=<YYYY-MM-DD>``."""
    return os.path.join(bronze_root, f"feed={feed}", f"date={date}")


def land_raw_entries(entries, feed, bronze_root=BRONZE_DIR):
    """Append raw NVD envelopes verbatim to compressed NDJSON, partitioned by date.

    Groups ``entries`` by their partition date and writes one gzipped NDJSON part
    file per partition, atomically (temp-then-rename). Each line is the raw envelope
    re-serialized with no transformation, cleaning, or field-dropping. Returns the
    list of part-file paths written (one per touched partition).
    """
    by_date = {}
    for entry in entries:
        if entry:
            by_date.setdefault(_entry_date(entry, feed), []).append(entry)

    written = []
    for date, group in by_date.items():
        partition = _partition_dir(bronze_root, feed, date)
        os.makedirs(partition, exist_ok=True)
        path = os.path.join(partition, f"part-{uuid.uuid4().hex}.ndjson.gz")
        tmp = path + ".tmp"
        with gzip.open(tmp, "wt", encoding="utf-8") as f:
            for entry in group:
                f.write(json.dumps(entry, ensure_ascii=False))
                f.write("\n")
        os.replace(tmp, path)  # atomic: readers see either nothing or the whole part
        written.append(path)

    if written:
        logger.info(
            "landed %d raw %s entries into %d bronze partition(s)",
            sum(len(g) for g in by_date.values()), feed, len(written),
        )
    return written


def _save_cursor(cursor_path, state):
    """Persist the minimal page cursor atomically (tmp + replace)."""
    tmp = cursor_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f)
    os.replace(tmp, cursor_path)


def land_feed(iter_pages, start, end, feed, *, bronze_root=BRONZE_DIR,
              cursor_path=None, start_index=0):
    """Stream one feed's raw pages to bronze, landing page-by-page.

    Drives ``iter_pages`` (an NVD page iterator yielding ``(raw_entries, next_index,
    total)``) over ``[start, end]`` and lands each page verbatim before moving on, so
    the whole window is never held in memory. When ``cursor_path`` is given, a minimal
    cursor (``next_index``) is persisted after each page is durably written, so a
    re-run can resume mid-feed. Returns the number of pages landed.

    Full window chunking (<=120 days), the circuit breaker, and the campaign-level
    cursor are out of scope for this slice (issue 002); the per-request retry/backoff
    in :mod:`src.extract.cve_api` is reused unchanged.
    """
    pages = 0
    for raw_entries, next_index, total in iter_pages(start, end, start_index):
        land_raw_entries(raw_entries, feed, bronze_root)
        pages += 1
        if cursor_path is not None:
            _save_cursor(
                cursor_path,
                {"feed": feed, "next_index": next_index, "total": total},
            )
        if next_index >= total:
            break
    return pages
