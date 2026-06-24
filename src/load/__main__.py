"""``python -m src.load`` — rebuild the gold warehouse.

By default rebuilds the live warehouse from the JSON stores (the legacy path). With
``--silver`` it rebuilds from the silver Parquet tier into a *scratch* warehouse
(issue 007), leaving the live warehouse authoritative until migration validation
(issue 008) promotes the new tier.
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
                    "the JSON stores. --silver: scratch warehouse from silver Parquet.",
    )
    parser.add_argument(
        "--silver", action="store_true",
        help="Build from the silver Parquet tier into the scratch warehouse "
             "(issue 007), leaving the live warehouse untouched.",
    )
    args = parser.parse_args(argv)
    configure_logging()

    if args.silver:
        counts = run_from_silver()
        db_path, source = DEFAULT_SCRATCH_DB_PATH, SILVER_DIR
        print(f"Scratch warehouse rebuilt from silver at {db_path}")
    else:
        counts = run()
        db_path, source = DEFAULT_DB_PATH, OUTPUT_DIR
        print(f"Warehouse rebuilt at {db_path}")
    print(f"  source: {source}")
    for table, n in counts.items():
        print(f"  {table:<20} {n:>9,}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
