"""``python -m src.load`` — rebuild the gold warehouse from the silver tier.

Post-migration (issue 009) the default rebuilds the **live** warehouse from the silver
Parquet tier — the legacy JSON-store path is retired (the stores were archived on the
strangler cutover, issue 008). ``--scratch`` builds into the scratch warehouse instead
(non-authoritative, for validation/experiments). ``--legacy`` still offers the old
JSON-store build for the grace period, but the stores are no longer present by default.
"""

import argparse

from ..config.config import OUTPUT_DIR, SILVER_DIR
from ..logging_config import configure_logging
from .run_load import (
    DEFAULT_DB_PATH,
    DEFAULT_SCRATCH_DB_PATH,
    run,
    run_from_silver,
)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="python -m src.load",
        description="Rebuild the gold DuckDB star + marts. Default: live warehouse from "
                    "the silver Parquet tier. --scratch: scratch warehouse from silver. "
                    "--legacy: the retired JSON-store build.",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--scratch", action="store_true",
        help="Build from silver into the non-authoritative scratch warehouse, leaving the "
             "live warehouse untouched.",
    )
    group.add_argument(
        "--legacy", action="store_true",
        help="Build the live warehouse from the legacy JSON stores (retired path; the "
             "stores were archived on the strangler cutover).",
    )
    args = parser.parse_args(argv)
    configure_logging()

    if args.legacy:
        counts = run()
        db_path, source = DEFAULT_DB_PATH, OUTPUT_DIR
        print(f"Warehouse rebuilt from the legacy JSON stores at {db_path}")
    elif args.scratch:
        counts = run_from_silver(db_path=DEFAULT_SCRATCH_DB_PATH)
        db_path, source = DEFAULT_SCRATCH_DB_PATH, SILVER_DIR
        print(f"Scratch warehouse rebuilt from silver at {db_path}")
    else:
        counts = run_from_silver(db_path=DEFAULT_DB_PATH)
        db_path, source = DEFAULT_DB_PATH, SILVER_DIR
        print(f"Warehouse rebuilt from silver at {db_path}")
    print(f"  source: {source}")
    for table, n in counts.items():
        print(f"  {table:<20} {n:>9,}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
