import os

import duckdb

from ..config.config import OUTPUT_DIR, SILVER_DIR
from ..logging_config import get_logger

logger = get_logger(__name__)

_SCHEMA_PATH = os.path.join(os.path.dirname(__file__), "schema.sql")
_SILVER_SCHEMA_PATH = os.path.join(os.path.dirname(__file__), "schema_silver.sql")
_MARTS_PATH = os.path.join(os.path.dirname(__file__), "marts.sql")
DATA_DIR = os.path.dirname(OUTPUT_DIR)
DEFAULT_DB_PATH = os.path.join(DATA_DIR, "warehouse.duckdb")
# Gold built from silver targets a SCRATCH warehouse (issue 007) so the live warehouse
# stays authoritative until migration validation (issue 008) promotes the new tier.
DEFAULT_SCRATCH_DB_PATH = os.path.join(DATA_DIR, "warehouse_scratch.duckdb")

# Core star tables built by schema.sql, in no particular order — used for the
# row-count summary and the test suite. Suffix naming: *_fact / *_dim / *_bridge.
STAR_TABLES = [
    "date_dim",
    "cpe_dim",
    "cwe_dim",
    "cvss_dim",
    "kev_dim",
    "cve_cpe_bridge",
    "cve_cwe_bridge",
    "cve_reference_bridge",
    "cve_cvss_bridge",
    "cve_fact",
]

# Derived marts built by marts.sql, in the order they are built.
# Suffix naming to match the star: *_mart. Marts are a GOLD-tier concern: they project
# off the silver-reading star and use its enrichment (KEV/EPSS on cve_fact, names on
# cwe_dim), so they are built only by the silver/gold path — the archived JSON build
# (retired on the strangler cutover) no longer builds marts.
MART_VIEWS = [
    "severity_trends_mart",
    "cvss_methodology_mart",
    "exploitability_mart",
    "vendor_risk_mart",
    "weakness_mart",
    "remediation_mart",
    "cve_catalog_mart",
    "product_lookup_mart",
    "product_index_mart",
    "kev_deadline_mart",
    "recent_activity_mart",
    "headline_stats_mart",
]

# Trailing window (days) for recent_activity_mart's "what's new" feed (issue 120). A
# substitutable constant: build_marts renders it into {{RECENT_WINDOW_DAYS}} so the window
# can be widened/narrowed without editing the SQL. Evaluated vs CURRENT_DATE at rebuild.
RECENT_ACTIVITY_WINDOW_DAYS = 30

# Everything the loader reports row counts for.
TABLES = STAR_TABLES + MART_VIEWS


def _render(path, store_dir):
    """Read a SQL file and substitute the store directory (forward slashes for DuckDB)."""
    with open(path, encoding="utf-8") as f:
        sql = f.read()
    return sql.replace("{{STORE_DIR}}", store_dir.replace("\\", "/"))


def _split_statements(sql):
    """Strip line comments and split the script into individual statements.

    Safe because none of the SQL string literals contain ``--`` or ``;``.
    """
    no_comments = "\n".join(line.split("--", 1)[0] for line in sql.splitlines())
    return [stmt.strip() for stmt in no_comments.split(";") if stmt.strip()]


def _render_silver(path, silver_dir):
    """Read a SQL file and substitute the silver directory (forward slashes for DuckDB)."""
    with open(path, encoding="utf-8") as f:
        sql = f.read()
    return sql.replace("{{SILVER_DIR}}", silver_dir.replace("\\", "/"))


def build_star(con, store_dir=OUTPUT_DIR):
    """Build the core star schema (source-of-truth layer) from the JSON stores."""
    for stmt in _split_statements(_render(_SCHEMA_PATH, store_dir)):
        con.execute(stmt)


def build_star_from_silver(con, silver_dir=SILVER_DIR):
    """Build the core star schema by reading the silver Parquet tier (issue 007).

    Produces the identical star shape and md5 keys as :func:`build_star`; only the
    source reads differ (``read_parquet`` of silver instead of ``read_json_auto`` of the
    JSON stores).
    """
    for stmt in _split_statements(_render_silver(_SILVER_SCHEMA_PATH, silver_dir)):
        con.execute(stmt)


def build_marts(con, store_dir=OUTPUT_DIR, recent_window_days=RECENT_ACTIVITY_WINDOW_DAYS):
    """Build the derived marts layer as thin projections off the star.

    Each statement in marts.sql is a goal-oriented `CREATE OR REPLACE TABLE … AS
    SELECT` projection off the core star (see MART_VIEWS for the current set).
    ``recent_window_days`` is substituted into recent_activity_mart's
    ``{{RECENT_WINDOW_DAYS}}`` trailing-window bound (issue 120).
    """
    sql = _render(_MARTS_PATH, store_dir).replace(
        "{{RECENT_WINDOW_DAYS}}", str(int(recent_window_days)))
    for stmt in _split_statements(sql):
        con.execute(stmt)


def load_warehouse(con, store_dir=OUTPUT_DIR):
    """Rebuild the core star in ``con`` from the archived JSON stores (retired path).

    This is the legacy JSON-store build, retired on the strangler cutover (the stores
    were archived). It builds the core star only inside a single transaction: the marts
    are a gold-tier concern that depend on the silver star's enrichment (KEV/EPSS on
    cve_fact, names on cwe_dim), which this build does not produce, so it does not build
    them. The load is a full, idempotent rebuild and performs no API calls. Returns a
    dict of table name -> row count.
    """
    con.execute("BEGIN TRANSACTION")
    try:
        build_star(con, store_dir)
    except Exception:
        con.execute("ROLLBACK")
        raise
    con.execute("COMMIT")
    # This build produces the core star only (no marts, no silver-only enrichment tables
    # such as kev_dim), so count only the tables it actually built.
    present = {r[0] for r in con.execute("SHOW TABLES").fetchall()}
    return {t: con.execute(f"SELECT count(*) FROM {t}").fetchone()[0]
            for t in TABLES if t in present}


def load_warehouse_from_silver(con, silver_dir=SILVER_DIR):
    """Rebuild the full two-layer warehouse in ``con`` from the silver Parquet tier.

    Identical contract to :func:`load_warehouse` — single transaction (rollback on any
    failure), full idempotent rebuild, no API calls — but the star reads silver Parquet.
    The marts are unchanged: they project off the star, not the source. Returns a dict of
    table name -> row count.
    """
    con.execute("BEGIN TRANSACTION")
    try:
        build_star_from_silver(con, silver_dir)
        build_marts(con, silver_dir)
    except Exception:
        con.execute("ROLLBACK")
        raise
    con.execute("COMMIT")
    return {t: con.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in TABLES}


def run(store_dir=OUTPUT_DIR, db_path=DEFAULT_DB_PATH):
    """Connect to the on-disk warehouse and rebuild it. Returns table row counts."""
    logger.info("rebuilding warehouse at %s from %s", db_path, store_dir)
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    con = duckdb.connect(db_path)
    try:
        counts = load_warehouse(con, store_dir)
        logger.info("warehouse rebuilt: %s", ", ".join(f"{t}={n}" for t, n in counts.items()))
        return counts
    finally:
        con.close()


def run_from_silver(silver_dir=SILVER_DIR, db_path=DEFAULT_SCRATCH_DB_PATH):
    """Rebuild the warehouse from silver into a SCRATCH database (issue 007).

    Targets ``DEFAULT_SCRATCH_DB_PATH`` by default, leaving the live warehouse
    (``DEFAULT_DB_PATH``) authoritative until migration validation (issue 008) promotes
    the new tier. Returns table row counts.
    """
    # Callers pick the target: the steady-state cycle passes the LIVE path, migration
    # validation the scratch default — name the actual file, not an assumed tier.
    tier = "SCRATCH" if db_path == DEFAULT_SCRATCH_DB_PATH else "LIVE"
    logger.info("rebuilding %s warehouse at %s from silver %s", tier, db_path, silver_dir)
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    con = duckdb.connect(db_path)
    try:
        counts = load_warehouse_from_silver(con, silver_dir)
        logger.info("%s warehouse rebuilt: %s", tier,
                    ", ".join(f"{t}={n}" for t, n in counts.items()))
        return counts
    finally:
        con.close()
