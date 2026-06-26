"""Seed the silver CPE dictionary from the archived legacy store (issue 009).

The strangler cutover (issue 008) archived the legacy ``cpe_dictionary_store.json`` rather
than deleting it. Those entries are *already enriched* — real NVD-harvested titles and
deprecation flags — so re-harvesting them from scratch over the rate-limited CPE API would
waste hours. This module lifts them into the silver dictionary Parquet, the catalog gold
now reads, so that enrichment carries forward and the silver-driven harvest
(:mod:`src.silver.harvest_dictionary`) only has to fill the *remaining* names.

It is a safe, offline, idempotent migration step:

* **Re-derives identity fields** through the current normalizer (``to_dictionary_record``)
  rather than trusting the archived ones, so a seeded row matches a freshly-harvested row
  byte-for-byte and unparseable names are dropped.
* **Never clobbers fresher data.** A name already in the silver dictionary (e.g. harvested
  off silver since the cutover) wins; the legacy entry only fills names not yet present.
* **Re-runnable.** Running it twice is a no-op for already-seeded names.

    python -m src.silver.seed_dictionary [--store-path PATH] [--silver-root DIR]

With no ``--store-path`` it auto-discovers the newest ``data/archive/processed-*/
cpe_dictionary_store.json``.
"""

import argparse
import glob
import json
import os

from ..config.config import OUTPUT_DIR, SILVER_DIR
from ..ledger.runs_ledger import RunsLedger
from ..store.cpe_dictionary_store import FILENAME, to_dictionary_record
from ..logging_config import configure_logging, get_logger
from .cpe_dictionary import write_cpe_dictionary
from .harvest_dictionary import read_dictionary

logger = get_logger(__name__)

# Stage name recorded in the runs ledger for a dictionary-seed run.
LEDGER_STAGE = "dictionary_seed"


def default_archive_store():
    """Newest archived ``cpe_dictionary_store.json`` under ``data/archive/``, or ``None``."""
    archive_root = os.path.join(os.path.dirname(OUTPUT_DIR), "archive")
    matches = glob.glob(os.path.join(archive_root, "processed-*", FILENAME))
    return max(matches) if matches else None  # timestamped names sort lexically by recency


def seed_dictionary_from_legacy(*, store_path, silver_root=SILVER_DIR, ledger=None):
    """Merge an archived legacy CPE dictionary store into the silver dictionary Parquet.

    Reads ``store_path`` (the legacy JSON store), re-derives each record's identity fields
    through the current normalizer, and adds only the names not already present in silver —
    so existing (fresher) entries are preserved. Writes the merged catalog atomically.
    Returns a summary dict. Recorded as one ``dictionary_seed`` ledger row when a ledger is
    supplied.
    """
    with open(store_path, encoding="utf-8") as f:
        legacy = json.load(f)
    existing = read_dictionary(silver_root)
    merged = {r["cpe_name"]: r for r in existing}

    summary = {"legacy": len(legacy), "added": 0, "already_present": 0, "unparseable": 0}

    def _run(handle=None):
        for entry in legacy:
            name = entry.get("cpe_name")
            if not name:
                summary["unparseable"] += 1
                continue
            if name in merged:
                summary["already_present"] += 1
                continue
            record = to_dictionary_record(name, entry.get("title"),
                                          entry.get("is_deprecated", False))
            if record is None:
                summary["unparseable"] += 1
                continue
            merged[name] = record
            summary["added"] += 1
        write_cpe_dictionary(list(merged.values()), silver_root=silver_root)
        summary["total"] = len(merged)
        if handle is not None:
            handle.rows_in = len(legacy)
            handle.rows_written = summary["added"]
        logger.info("dictionary seed: %d legacy entr(y/ies) -> %d added, %d already present, "
                    "%d unparseable; silver dictionary now holds %d",
                    summary["legacy"], summary["added"], summary["already_present"],
                    summary["unparseable"], summary["total"])
        return summary

    if ledger is None:
        return _run()
    with ledger.run(stage=LEDGER_STAGE) as handle:
        return _run(handle)


def main(argv=None, *, seed=seed_dictionary_from_legacy, ledger_factory=RunsLedger):
    """``python -m src.silver.seed_dictionary`` — seed silver from the archived legacy store."""
    parser = argparse.ArgumentParser(
        prog="python -m src.silver.seed_dictionary",
        description="Seed the silver CPE dictionary from the archived legacy store so its "
                    "already-harvested titles carry forward (issue 009). Offline, idempotent.",
    )
    parser.add_argument("--store-path", default=None,
                        help="Legacy cpe_dictionary_store.json to seed from "
                             "(default: newest under data/archive/processed-*/).")
    parser.add_argument("--silver-root", default=SILVER_DIR,
                        help="Silver tier root to write into (default: %(default)s).")
    args = parser.parse_args(argv)
    configure_logging()

    store_path = args.store_path or default_archive_store()
    if not store_path or not os.path.exists(store_path):
        print("error: no legacy dictionary store found to seed from "
              "(pass --store-path, or check data/archive/).")
        return 1

    summary = seed(store_path=store_path, silver_root=args.silver_root,
                   ledger=ledger_factory())
    print(f"Silver dictionary seeded from {store_path}")
    print(f"  legacy entries:   {summary['legacy']}")
    print(f"  added:            {summary['added']}")
    print(f"  already present:  {summary['already_present']}")
    print(f"  unparseable:      {summary['unparseable']}")
    print(f"  silver total now: {summary['total']}")
    print("Run `python -m src.silver.harvest_dictionary` to fill the remaining names "
          "off silver criteria (it skips everything just seeded).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
