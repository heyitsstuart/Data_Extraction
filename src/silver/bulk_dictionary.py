"""Bulk CPE dictionary: download once, resolve criteria locally (issue 009 follow-up).

The per-name harvest (:mod:`src.silver.harvest_dictionary`) asks NVD one
``cpeMatchString`` question per criteria — ~370k rate-limited requests that need days of
continuous NVD uptime the service does not provide (runs ledger: day-long runs netting
3–10k titles before aborting). This module replaces that crawl with two local-friendly
steps:

1. **Download** (``download_full_dictionary``): page the *entire* NVD CPE dictionary
   (~1.4M entries, ~140 max-size pages ≈ minutes of request budget) into per-page
   Parquet files under ``data/silver/cpe_dictionary_full/``. Each page is landed
   atomically as it arrives, so an interruption resumes from the last landed page —
   the resume cursor is derived from the page files themselves, no separate state file.
   Only the three fields silver needs (``cpe_name``, ``title``, ``deprecated``) are
   kept; a re-download is cheap, so the raw envelopes are not retained.
2. **Resolve** (``resolve_criteria``): match the distinct silver ``criteria`` against
   the downloaded dictionary *locally* — replicating ``cpeMatchString``'s wildcard
   semantics component-by-component — and merge the winning titles into the silver
   dictionary Parquet via the same records the harvest wrote. Zero API calls; the
   whole backlog resolves in one run.

Entries already in the silver dictionary (from prior harvests) are kept and skipped,
and each step records one runs-ledger row. This module is the **one-time** bulk load;
NVD keeps publishing new and edited entries, but staying fresh does **not** mean
re-running this download — that is the job of the cheap incremental
:mod:`.refresh_dictionary`, which pulls only the entries modified since the last refresh
and re-resolves just the touched criteria.

    python -m src.silver.bulk_dictionary [--download-only | --resolve-only]
"""

import argparse
import glob
import os
import re
import uuid
from fnmatch import fnmatchcase

import duckdb

from ..config.config import SILVER_DIR
from ..extract.cpe_dictionary import iter_full_dictionary_pages
from ..ledger.runs_ledger import RunsLedger
from ..ledger.stage_lock import StageAlreadyRunning, StageLock
from ..logging_config import configure_logging, get_logger
from ..store.cpe_dictionary_store import to_dictionary_record
from .cpe_dictionary import write_cpe_dictionary
from .harvest_dictionary import read_dictionary, read_silver_criteria

logger = get_logger(__name__)

# Stage names recorded in the runs ledger, one row per step.
DOWNLOAD_STAGE = "dictionary_bulk_download"
RESOLVE_STAGE = "dictionary_resolve"
# Lock name for the whole bulk job (download + resolve), so two bulk runs never overlap.
BULK_STAGE = "dictionary_bulk"

# Same contract as the harvest CLI: exit 2 means "NVD unavailable, progress preserved,
# re-run the same command to resume" — distinct from a real failure.
EXIT_OK = 0
EXIT_RESUMABLE = 2
# Exit code when another instance of this stage already holds the lock (see stage_lock).
EXIT_LOCKED = 3


def full_dictionary_dir(silver_root=SILVER_DIR):
    """Directory holding the bulk-downloaded full-dictionary page Parquets."""
    return os.path.join(silver_root, "cpe_dictionary_full")


def _page_files(silver_root):
    """The landed page files, in start-index order."""
    return sorted(glob.glob(os.path.join(full_dictionary_dir(silver_root),
                                         "page-*.parquet")))


def _update_files(silver_root):
    """Incremental-refresh update files (see :mod:`.refresh_dictionary`), oldest first."""
    return sorted(glob.glob(os.path.join(full_dictionary_dir(silver_root),
                                         "updates-*.parquet")))


def resume_index(silver_root=SILVER_DIR):
    """Where the next download should start: entries already landed, derived from disk.

    Pages are named by their NVD ``startIndex`` and landed strictly in order, so the
    resume point is the last page's start index plus its row count — correct whether
    that page was full or the short final one, and independent of the page size a
    previous run used. ``0`` when nothing is landed yet.
    """
    files = _page_files(silver_root)
    if not files:
        return 0
    last = files[-1]
    start = int(re.search(r"page-(\d+)\.parquet$", last).group(1))
    con = duckdb.connect()
    try:
        rows = con.execute("SELECT COUNT(*) FROM read_parquet(?)",
                           [last.replace("\\", "/")]).fetchone()[0]
    finally:
        con.close()
    return start + rows


def _write_page(silver_root, start_index, entries):
    """Land one downloaded page atomically as ``page-<startIndex>.parquet``."""
    return _write_entries(silver_root, f"page-{start_index:09d}.parquet", entries)


def _write_entries(silver_root, basename, entries):
    """Land ``entries`` atomically as ``<basename>`` in the full-dictionary directory."""
    directory = full_dictionary_dir(silver_root)
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, basename)
    con = duckdb.connect()
    try:
        con.execute("CREATE TEMP TABLE _page (cpe_name VARCHAR, title VARCHAR, "
                    "deprecated BOOLEAN)")
        con.executemany("INSERT INTO _page VALUES (?, ?, ?)",
                        [[e["cpe_name"], e.get("title"), bool(e.get("deprecated", False))]
                         for e in entries])
        tmp = os.path.join(directory, f".tmp-{uuid.uuid4().hex}.parquet")
        con.execute(f"COPY _page TO '{tmp.replace(chr(92), '/')}' (FORMAT PARQUET)")
        os.replace(tmp, path)
    finally:
        con.close()
    return path


def download_full_dictionary(*, silver_root=SILVER_DIR, ledger=None,
                             pages=iter_full_dictionary_pages):
    """Download the full NVD CPE dictionary into per-page Parquets, resumably.

    Starts (or resumes) from :func:`resume_index` and lands each page before asking for
    the next, so an interruption or an NVD outage loses at most the in-flight page. A
    page fetch that exhausts its retry budget propagates ``RuntimeError`` — the ledger
    records a ``failed`` row with the pages landed so far, and a later run resumes.
    Returns a summary dict.
    """
    start = resume_index(silver_root)

    def _run(handle=None):
        totals = {"resumed_from": start, "pages": 0, "entries": 0, "total": None}
        cursor = start
        for entries, next_index, total in pages(start_index=start):
            totals["total"] = total
            if entries:
                _write_page(silver_root, cursor, entries)
                totals["pages"] += 1
                totals["entries"] += len(entries)
                if handle is not None:
                    handle.pages = totals["pages"]
                    handle.rows_written = totals["entries"]
            cursor = next_index
        logger.info("bulk dictionary download: %d page(s), %d entr(y/ies) landed "
                    "(resumed from %d, dictionary total %s)",
                    totals["pages"], totals["entries"], start, totals["total"])
        return totals

    if ledger is None:
        return _run()
    with ledger.run(stage=DOWNLOAD_STAGE) as handle:
        return _run(handle)


# ---------------------------------------------------------------------------
# Local criteria resolution (the offline replacement for cpeMatchString)
# ---------------------------------------------------------------------------

# CPE 2.3 formatted-string component positions after `cpe:2.3:`. Vendor/product anchor
# the index; the rest are pattern-matched per criteria. Split is on bare ':' (values
# escape colons as '\:', which a naive split misaligns — such names are rare and are
# simply left unresolved, the same trade-off normalize_cpe_string already makes).
_N_COMPONENTS = 11  # part..other


def _components(cpe_name):
    """The 11 components of a CPE 2.3 name (part..other), padded with '-' if short."""
    parts = cpe_name.split(":")[2:2 + _N_COMPONENTS]
    parts += ["-"] * (_N_COMPONENTS - len(parts))
    return parts


def vendor_product_key(cpe_name):
    """The lowercased ``(vendor, product)`` of a CPE name — the index/staleness key.

    Computed from the raw formatted string (criteria or dictionary name alike), so keys
    from either side compare directly — unlike the *normalized* identity fields on the
    stored records, which fold wildcards and underscores.
    """
    comps = _components(cpe_name)
    return (comps[1].lower(), comps[2].lower())


def _component_matches(pattern, value):
    """One criteria component vs one dictionary-name component.

    ``*`` (ANY) on either side matches anything; embedded wildcards in the criteria
    (``1.2.*``) are honoured via fnmatch; otherwise a case-insensitive equality —
    the pragmatic reading of CPE name matching (NISTIR 7696) that mirrors what
    ``cpeMatchString`` returned for these same criteria.
    """
    if pattern == "*" or value == "*":
        return True
    if "*" in pattern or "?" in pattern:
        return fnmatchcase(value.lower(), pattern.lower())
    return pattern.lower() == value.lower()


def load_full_index(silver_root=SILVER_DIR, *, only_keys=None):
    """Index the downloaded dictionary by ``(vendor, product)`` for O(1) bucket lookup.

    Reads the bulk ``page-*`` files plus any incremental ``updates-*`` files, keeping
    exactly one row per ``cpe_name``: updates override the original pages, and later
    updates (timestamp-named, so lexically ordered) override earlier ones. Each bucket
    holds ``(components, title, deprecated)`` tuples. Returns ``None`` when no pages
    are downloaded yet (caller decides how to report that).

    ``only_keys`` — a set of ``(vendor, product)`` tuples — restricts the read to just
    those buckets (pushed down into SQL via ``split_part`` on ``cpe_name``), so an
    *incremental refresh* materializes only the handful of touched buckets instead of the
    whole ~1.8M-entry mirror. Omit it (the bulk one-time resolve) to index everything.
    """
    files = _page_files(silver_root)
    if not files:
        return None
    files = [f.replace("\\", "/") for f in files + _update_files(silver_root)]
    where, params = "", [files]
    if only_keys:
        pairs = list(only_keys)
        placeholders = ", ".join(["(?, ?)"] * len(pairs))
        # vendor is the 4th colon-field of a cpe:2.3 name, product the 5th (see _components).
        where = ("WHERE (lower(split_part(cpe_name, ':', 4)), "
                 f"lower(split_part(cpe_name, ':', 5))) IN ({placeholders})")
        params.extend(v for pair in pairs for v in pair)
    con = duckdb.connect()
    try:
        rows = con.execute(
            f"""
            SELECT cpe_name, title, deprecated FROM (
                SELECT cpe_name, title, deprecated, row_number() OVER (
                    PARTITION BY cpe_name
                    ORDER BY (filename LIKE '%updates-%') DESC, filename DESC
                ) AS rn
                FROM read_parquet(?, filename = true)
                {where}
            ) WHERE rn = 1
            """,
            params,
        ).fetchall()
    finally:
        con.close()
    index = {}
    for name, title, deprecated in rows:
        comps = _components(name)
        key = (comps[1].lower(), comps[2].lower())  # vendor, product
        index.setdefault(key, []).append((comps, title, bool(deprecated)))
    scope = "touched-bucket" if only_keys else "full"
    logger.info("cpe dictionary: indexed %d entr(y/ies) across %d vendor/product bucket(s) "
                "(%s scope)", len(rows), len(index), scope)
    return index


def _lookup(index, criteria):
    """Resolve one criteria against the local index; ``None`` when nothing matches.

    Requires a concrete vendor and product (criteria virtually always have them; a
    wildcarded vendor/product cannot use the bucket index and is left unresolved).
    Within the bucket, the remaining components are pattern-matched and the winner is
    the first non-deprecated titled match, falling back to any titled match, then any
    match — the same "representative entry" role ``products[0]`` played for the API.
    """
    comps = _components(criteria)
    vendor, product = comps[1], comps[2]
    if any(c in vendor or c in product for c in "*?"):
        return None
    bucket = index.get((vendor.lower(), product.lower()))
    if not bucket:
        return None
    matches = [
        (entry_comps, title, deprecated)
        for entry_comps, title, deprecated in bucket
        if all(_component_matches(c, v) for c, v in
               zip((comps[0], *comps[3:]), (entry_comps[0], *entry_comps[3:])))
    ]
    if not matches:
        return None
    _, title, deprecated = min(
        matches, key=lambda m: (m[2], m[1] is None)  # prefer non-deprecated, titled
    )
    return {"title": title, "deprecated": deprecated}


def resolve_criteria(*, silver_root=SILVER_DIR, ledger=None, stale_keys=None):
    """Resolve every unresolved silver criteria against the downloaded dictionary.

    Reads the distinct ``criteria`` from silver ``cpe_match``, skips names already in
    the silver dictionary (prior harvests or prior resolves), looks the rest up in the
    local full-dictionary index, and rewrites the silver dictionary Parquet once with
    the merged result. Criteria with no dictionary match are left out (they LEFT JOIN
    to NULL titles in gold, exactly as before). Zero API calls. Returns a summary dict.

    ``stale_keys`` — a set of :func:`vendor_product_key` tuples whose dictionary entries
    just changed (an incremental refresh landed updates for them) — forces the matching
    criteria to be *re*-resolved instead of skipped as known, so title edits and
    deprecation flips propagate into the serving catalog rather than staying write-once.
    It *also* scopes the work to those buckets: only the mirror's touched buckets are
    indexed, and only criteria in a touched bucket are candidates — the rest cannot have
    changed, so an incremental refresh does not re-attempt every one of the ~90k criteria
    that match nothing (the dominant cost when this ran the full sweep every time).
    Omit ``stale_keys`` (the bulk one-time resolve) to sweep the whole backlog.

    Raises ``FileNotFoundError`` when no bulk download has been landed yet.
    """
    index = load_full_index(silver_root, only_keys=stale_keys)
    if index is None:
        raise FileNotFoundError(
            f"no bulk dictionary pages under {full_dictionary_dir(silver_root)} - "
            "run the download step first (python -m src.silver.bulk_dictionary)"
        )
    criteria = read_silver_criteria(silver_root)
    merged = {r["cpe_name"]: r for r in read_dictionary(silver_root)}
    dropped = 0
    if stale_keys:
        fresh = {name: rec for name, rec in merged.items()
                 if vendor_product_key(name) not in stale_keys}
        dropped = len(merged) - len(fresh)
        merged = fresh
    known = len(merged)
    candidates = [c for c in dict.fromkeys(criteria) if c not in merged]
    if stale_keys:
        candidates = [c for c in candidates if vendor_product_key(c) in stale_keys]

    def _run(handle=None):
        if handle is not None:
            handle.rows_in = len(candidates)
        resolved = unmatched = 0
        for crit in candidates:
            entry = _lookup(index, crit)
            if entry is None:
                unmatched += 1
                continue
            record = to_dictionary_record(crit, entry["title"], entry["deprecated"])
            if record is None:
                unmatched += 1
                continue
            merged[crit] = record
            resolved += 1
        if resolved or dropped:
            write_cpe_dictionary(list(merged.values()), silver_root=silver_root)
        if handle is not None:
            handle.rows_written = resolved
        summary = {"criteria": len(criteria), "known": known,
                   "candidates": len(candidates), "resolved": resolved,
                   "unmatched": unmatched, "re_resolved": dropped}
        logger.info("dictionary resolve: %(resolved)d of %(candidates)d candidate(s) "
                    "resolved locally, %(unmatched)d unmatched (%(known)d already known, "
                    "%(re_resolved)d re-resolved as stale)", summary)
        return summary

    if ledger is None:
        return _run()
    with ledger.run(stage=RESOLVE_STAGE) as handle:
        return _run(handle)


def main(argv=None, *, download=download_full_dictionary, resolve=resolve_criteria,
         ledger_factory=RunsLedger, lock=None):
    """``python -m src.silver.bulk_dictionary`` — bulk download, then resolve locally."""
    parser = argparse.ArgumentParser(
        prog="python -m src.silver.bulk_dictionary",
        description="Download the full NVD CPE dictionary (resumable, ~140 pages), then "
                    "resolve silver criteria against it locally - the bulk replacement "
                    "for the per-name title harvest.",
    )
    parser.add_argument("--silver-root", default=SILVER_DIR,
                        help="Silver tier root to read/write (default: %(default)s).")
    step = parser.add_mutually_exclusive_group()
    step.add_argument("--download-only", action="store_true",
                      help="Only land/resume the full-dictionary download.")
    step.add_argument("--resolve-only", action="store_true",
                      help="Only resolve criteria against an already-landed download.")
    args = parser.parse_args(argv)
    configure_logging()

    lock = lock if lock is not None else StageLock(BULK_STAGE)
    try:
        with lock:
            ledger = ledger_factory()
            if not args.resolve_only:
                try:
                    dl = download(silver_root=args.silver_root, ledger=ledger)
                except RuntimeError as exc:
                    print(f"Bulk download paused - NVD persistently unavailable.\n  {exc}")
                    print("  Pages landed so far are persisted. Re-run the same command "
                          "to resume.")
                    return EXIT_RESUMABLE
                print(f"Bulk download complete - {dl['entries']} entr(y/ies) in {dl['pages']} "
                      f"page(s) this run (resumed from index {dl['resumed_from']}; dictionary "
                      f"total {dl['total']}).")

            if not args.download_only:
                summary = resolve(silver_root=args.silver_root, ledger=ledger)
                print(f"Resolve complete - {summary['criteria']} distinct criteria in silver, "
                      f"{summary['known']} already known; resolved {summary['resolved']} of "
                      f"{summary['candidates']} candidate(s) locally ({summary['unmatched']} "
                      f"unmatched). Zero API calls. Recorded to the runs ledger.")
            return EXIT_OK
    except StageAlreadyRunning as exc:
        print(f"Bulk dictionary skipped - {exc}. Not starting a second run.")
        return EXIT_LOCKED


if __name__ == "__main__":
    raise SystemExit(main())
