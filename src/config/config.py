import os

# Configuration constants
OUTPUT_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "data", "processed"
)
# Bronze tier: immutable raw NVD landing (compressed NDJSON, partitioned by feed +
# date). Append-only, never mutated, kept out of version control (rebuildable from NVD).
BRONZE_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "data", "bronze"
)
# Silver tier: typed, deduplicated, month-partitioned Parquet derived from bronze.
# Rebuildable from bronze with zero API calls; kept out of version control.
SILVER_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "data", "silver"
)
LAST_RUN_FILE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "data", "last_run.txt"
)
# Runs ledger: append-only DuckDB table, one row per stage run (window, pages, rows
# in/out, status, error, timing). The queryable replacement for state scattered across
# loose files; rebuildable history, kept out of version control.
LEDGER_DB = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "data", "runs_ledger.duckdb"
)
LOG_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "logs"
)
# Serving tier: the root under which the publish step writes versioned, immutable
# snapshots (one directory per snapshot) plus a `current` pointer file. Every serving
# layer reads snapshots here, never the live warehouse, resolving DuckDB's single-writer
# conflict. Rebuildable from the warehouse; kept out of version control like the other tiers.
SERVE_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "data", "serve"
)
# Snapshots the publish step retains; older ones are pruned on publish (never the one
# `current` points at). Env-configurable so operators can widen the rollback window
# without a code change, mirroring how API_URL/API_KEY read the environment below.
SERVE_RETAIN = int(os.getenv("SERVE_RETAIN", "5"))
# Stage locks: one lockfile per stage so a scheduled job never runs concurrently with a
# still-running instance of itself (the pipeline's "never a second run of the same job"
# rule). Ephemeral coordination state, kept out of version control like the ledger.
LOCK_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "data", "locks"
)
API_URL = os.getenv("NVD_API_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0")
API_KEY = os.getenv("NVD_API_KEY", "")

# /search admission control (issue 181). Search is the one endpoint whose CPU cost is not
# proportional to its output, so its bound is on concurrent work rather than on rows or on
# any property of the query. Sized off the host's cores, deliberately: the per-query
# timings that a query-shaped bound would need vary ~2x run to run, while "do not run more
# CPU-bound searches at once than this box has cores to spare" needs no such measurement.
# Half the cores leaves the other half for the cheap endpoints and the daily pipeline that
# shares the box (issue 174). Env-configurable so the deployment can tune it against real
# traffic without a code change, mirroring SERVE_RETAIN.
SEARCH_CONCURRENCY = int(os.getenv("SEARCH_CONCURRENCY", str(max(1, (os.cpu_count() or 4) // 2))))
# How long a search waits for a slot before it is shed. Non-zero because two searches
# overlapping briefly is ordinary traffic, not overload, and shedding those would make the
# endpoint flaky under normal use; bounded because a caller waiting behind a full queue is
# better told to retry than left holding a connection.
SEARCH_ADMISSION_WAIT = float(os.getenv("SEARCH_ADMISSION_WAIT", "1.0"))
