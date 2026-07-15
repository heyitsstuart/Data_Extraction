"""``python -m src.pipeline`` — the default operating mode: one steady-state cycle.

Post-migration (issue 009) a normal incremental run is the medallion flow — bronze →
silver → gold → publish (issue 129), in sequence, each stage recorded to the runs
ledger. The legacy
JSON-store path (``src.pipeline.run_pipeline``) is retired and no longer the default.
"""

from .steady_state import main

if __name__ == "__main__":
    raise SystemExit(main())
