"""Standalone CPE-dictionary backfill.

(Re)populates CPE titles/deprecation for products referenced by CVEs **without
touching the CVE/CPE/CVSS stores or ``last_run.txt``**. Use it when the main
pipeline's harvest was cut short (e.g. a network blip): because that harvest only
covers names referenced by CVEs newer than ``last_run``, an interrupted run leaves
older referenced names un-harvested forever — this fills them in.

It re-fetches the CVE window to recover the exact raw CPE *criteria* strings, since
the normalized ``cpe_store`` doesn't retain them and reconstructing them from the
eight identity fields would be lossy (and could change which dictionary title a
product resolves to). It then harvests only names not already in the dictionary
(the ``known_names`` skip-list) via the same batched, rate-limited, per-name-tolerant
harvest the pipeline uses — so it's safe to re-run and resumes where it left off.

    python -m src.pipeline.backfill_cpe_dictionary [--since 2026-05-25]
"""

import argparse
from datetime import datetime, timezone

from ..config.config import OUTPUT_DIR
from ..extract.cve_api import fetch_published_cves, fetch_modified_cves
from ..extract.cpe_dictionary import HarvestAborted
from ..transform.merger import merge_cve_records
from ..store.cpe_dictionary_store import CPEDictionaryStore
from ..logging_config import configure_logging, get_logger
from .run_pipeline import _harvest_cpe_titles

logger = get_logger(__name__)

# The window the current stores were built from; overridable with --since.
DEFAULT_SINCE = "2026-05-25T00:00:00"


def backfill(since, store_dir=OUTPUT_DIR):
    """Harvest dictionary titles for CPEs referenced by CVEs in the window.

    ``since`` is a tz-aware datetime. Returns the number of titles persisted this run
    (names already in the dictionary are skipped, so a resumed run returns only the
    remainder). If the harvest's failure-rate breaker trips (NVD down), the run stops
    early but every title harvested up to that point is kept — re-run later to resume.
    """
    logger.info("backfill: fetching CVE window since %s to recover referenced CPE criteria",
                since.isoformat())
    cves = fetch_published_cves(since) + fetch_modified_cves(since)
    incoming = merge_cve_records(cves)
    logger.info("backfill: %d unique CVEs in window", len(incoming))

    dict_store = CPEDictionaryStore(store_dir)
    before = len(dict_store.known_names())
    try:
        _harvest_cpe_titles(incoming, dict_store)
    except HarvestAborted as e:
        after = len(dict_store.known_names())
        logger.warning(
            "backfill aborted early (NVD unavailable): %s; %d titles persisted this run "
            "(dictionary %d -> %d names). Re-run when NVD recovers to resume.",
            e, after - before, before, after,
        )
        return after - before
    after = len(dict_store.known_names())
    logger.info("backfill complete: %d titles harvested this run (dictionary %d -> %d names)",
                after - before, before, after)
    return after - before


def main():
    parser = argparse.ArgumentParser(
        description="Backfill CPE dictionary titles. Does not write the CVE/CPE/CVSS "
                    "stores or last_run.txt; resumable.",
    )
    parser.add_argument(
        "--since", default=DEFAULT_SINCE,
        help="ISO datetime for the CVE-window start (default: %(default)s)",
    )
    args = parser.parse_args()

    configure_logging()
    since = datetime.fromisoformat(args.since)
    if since.tzinfo is None:
        since = since.replace(tzinfo=timezone.utc)
    backfill(since)


if __name__ == "__main__":
    main()
