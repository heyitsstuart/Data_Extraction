"""Incremental CPE dictionary mirror refresh, off NVD's lastModified window.

The bulk download (:mod:`.bulk_dictionary`) lands a point-in-time mirror of the NVD CPE
dictionary; NVD then keeps publishing — new products daily, plus occasional edits to
existing entries (retitles, deprecation flips). Rather than re-downloading ~1.4M entries
to stay fresh, this job asks ``/cpes/2.0`` for only the entries **modified since the
last refresh** (``lastModStartDate``/``lastModEndDate``, auto-chunked to NVD's 120-day
cap) — typically a page or two, minutes of work — and lands them as ``updates-*.parquet``
files beside the bulk pages. ``load_full_index`` lets updates override pages per
``cpe_name``, so the mirror behaves as if freshly downloaded.

After landing, the serving catalog is re-resolved with the affected ``(vendor, product)``
keys marked stale, so changed titles/deprecations **propagate** to already-resolved
criteria instead of staying write-once — and brand-new criteria get their usual top-up
in the same pass.

The refresh window is ``[last_refresh, now]``, stamped in ``refresh_state.json`` inside
the mirror directory only after the fetch lands completely. A first refresh (no stamp)
baselines from the oldest bulk page's file mtime — when the mirror began. A failed run
does not advance the stamp; landed updates are harmless overlap on the next run (the
newest file wins per name). One ``dictionary_refresh`` ledger row is recorded per run,
mirroring the KEV/EPSS/CWE refresh jobs — and like them this is reference-data work,
outside the steady-state critical path.

    python -m src.silver.refresh_dictionary
"""

import argparse
import json
import os
from datetime import datetime, timezone

from ..config.config import SILVER_DIR
from ..extract.cpe_dictionary import iter_modified_dictionary_pages
from ..ledger.runs_ledger import RunsLedger
from ..ledger.stage_lock import StageAlreadyRunning, StageLock
from ..logging_config import configure_logging, get_logger
from .bulk_dictionary import (
    _page_files,
    _write_entries,
    full_dictionary_dir,
    resolve_criteria,
    vendor_product_key,
)

logger = get_logger(__name__)

# Stage name recorded in the runs ledger, following the *_refresh convention.
LEDGER_STAGE = "dictionary_refresh"

STATE_FILENAME = "refresh_state.json"

EXIT_OK = 0
EXIT_RESUMABLE = 2
# Exit code when another instance of this stage already holds the lock (see stage_lock).
# StageAlreadyRunning subclasses RuntimeError, so the lock is acquired *outside* the
# RuntimeError-as-resumable handler below to keep the two cases distinct.
EXIT_LOCKED = 3


def _state_path(silver_root=SILVER_DIR):
    return os.path.join(full_dictionary_dir(silver_root), STATE_FILENAME)


def read_last_refresh(silver_root=SILVER_DIR):
    """When the mirror was last brought current (the next refresh window's start).

    The ``refresh_state.json`` stamp if a refresh has completed; otherwise the oldest
    bulk page's mtime — the moment the mirror started being fetched, so the first
    incremental window covers everything NVD changed since the download began (overlap
    with entries fetched later in the download is harmless upsert).

    Raises ``FileNotFoundError`` when there is no mirror to refresh at all.
    """
    path = _state_path(silver_root)
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return datetime.fromisoformat(json.load(f)["last_refresh"])
    pages = _page_files(silver_root)
    if not pages:
        raise FileNotFoundError(
            f"no bulk dictionary mirror under {full_dictionary_dir(silver_root)} - "
            "run the full download first (python -m src.silver.bulk_dictionary)"
        )
    return datetime.fromtimestamp(min(os.path.getmtime(p) for p in pages),
                                  tz=timezone.utc)


def _write_last_refresh(silver_root, when):
    path = _state_path(silver_root)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"last_refresh": when.isoformat()}, f)
    os.replace(tmp, path)


def refresh_dictionary(*, silver_root=SILVER_DIR, ledger=None,
                       pages=iter_modified_dictionary_pages,
                       resolve=resolve_criteria, now=None):
    """Fetch dictionary entries modified since the last refresh and re-resolve.

    Lands the window's entries as timestamp-named ``updates-*.parquet`` files (one per
    fetched page), stamps the refresh state, then re-resolves the serving catalog with
    the touched ``(vendor, product)`` keys stale. The stamp only advances after the
    whole window has landed, so an aborted fetch is re-covered next run. When the
    window brought nothing, the resolve is skipped entirely. Returns a summary dict.
    """
    start = read_last_refresh(silver_root)
    end = now or datetime.now(timezone.utc)

    def _run(handle=None):
        stamp = end.strftime("%Y%m%dT%H%M%S%f")
        landed = 0
        stale = set()
        seq = 0
        for entries, _next, _total in pages(start, end):
            if not entries:
                continue
            _write_entries(silver_root, f"updates-{stamp}-{seq:04d}.parquet", entries)
            seq += 1
            landed += len(entries)
            stale.update(vendor_product_key(e["cpe_name"]) for e in entries)
            if handle is not None:
                handle.pages = seq
                handle.rows_written = landed
        summary = {"window_start": start, "window_end": end,
                   "entries": landed, "products_touched": len(stale)}
        logger.info("dictionary refresh: %d modified entr(y/ies) landed for %s..%s "
                    "(%d vendor/product key(s) touched)",
                    landed, start.isoformat(), end.isoformat(), len(stale))
        if landed:
            summary["resolve"] = resolve(silver_root=silver_root, ledger=ledger,
                                         stale_keys=stale)
        # Stamp only once the updates are landed AND re-resolved: a failure anywhere
        # leaves the window open, and the next run re-covers it (harmless upsert,
        # stale keys recomputed).
        _write_last_refresh(silver_root, end)
        return summary

    if ledger is None:
        return _run()
    with ledger.run(stage=LEDGER_STAGE, window_start=start, window_end=end) as handle:
        return _run(handle)


def main(argv=None, *, refresh=refresh_dictionary, ledger_factory=RunsLedger, lock=None):
    """``python -m src.silver.refresh_dictionary`` — incremental mirror refresh + re-resolve."""
    parser = argparse.ArgumentParser(
        prog="python -m src.silver.refresh_dictionary",
        description="Fetch NVD CPE dictionary entries modified since the last refresh "
                    "(lastModStartDate window), update the local mirror, and re-resolve "
                    "the affected criteria. The cheap complement to the bulk download.",
    )
    parser.add_argument("--silver-root", default=SILVER_DIR,
                        help="Silver tier root to read/write (default: %(default)s).")
    args = parser.parse_args(argv)
    configure_logging()

    lock = lock if lock is not None else StageLock(LEDGER_STAGE)
    try:
        with lock:
            try:
                summary = refresh(silver_root=args.silver_root, ledger=ledger_factory())
            except RuntimeError as exc:
                print(f"Dictionary refresh paused - NVD persistently unavailable.\n  {exc}")
                print("  The refresh window was not advanced. Re-run the same command "
                      "to resume.")
                return EXIT_RESUMABLE
    except StageAlreadyRunning as exc:
        print(f"Dictionary refresh skipped - {exc}. Not starting a second run.")
        return EXIT_LOCKED

    window = f"{summary['window_start'].isoformat()} .. {summary['window_end'].isoformat()}"
    if not summary["entries"]:
        print(f"Dictionary refresh complete - no entries modified in {window}. "
              "Mirror already current.")
        return EXIT_OK
    res = summary["resolve"]
    print(f"Dictionary refresh complete - {summary['entries']} modified entr(y/ies) for "
          f"{window}, touching {summary['products_touched']} product(s).")
    print(f"  Re-resolve: {res['resolved']} of {res['candidates']} candidate(s) resolved "
          f"({res['re_resolved']} stale re-resolved, {res['unmatched']} unmatched). "
          "Recorded to the runs ledger.")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
