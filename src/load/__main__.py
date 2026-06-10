from ..config.config import OUTPUT_DIR
from ..logging_config import configure_logging
from .run_load import DEFAULT_DB_PATH, run


def main():
    configure_logging()
    counts = run()
    print(f"Warehouse rebuilt at {DEFAULT_DB_PATH}")
    print(f"  source: {OUTPUT_DIR}")
    for table, n in counts.items():
        print(f"  {table:<20} {n:>9,}")


if __name__ == "__main__":
    main()
