import os

import duckdb

from ..config.config import OUTPUT_DIR
from ..logging_config import get_logger

logger = get_logger(__name__)

_SCHEMA_PATH = os.path.join(os.path.dirname(__file__), "schema.sql")
_MARTS_PATH = os.path.join(os.path.dirname(__file__), "marts.sql")
DATA_DIR = os.path.dirname(OUTPUT_DIR)
DEFAULT_DB_PATH = os.path.join(DATA_DIR, "warehouse.duckdb")

# Core star tables built by schema.sql, in no particular order — used for the
# row-count summary and the test suite. Suffix naming: *_fact / *_dim / *_bridge.
STAR_TABLES = [
    "date_dim",
    "cpe_dim",
    "cwe_dim",
    "cvss_dim",
    "cve_cpe_bridge",
    "cve_cwe_bridge",
    "cve_reference_bridge",
    "cve_cvss_bridge",
    "cve_fact",
]

# Derived marts built by marts.sql, in the order they are built.
# Suffix naming to match the star: *_mart.
MART_VIEWS = [
    "severity_trends_mart",
    "cvss_methodology_mart",
    "exploitability_mart",
    "vendor_risk_mart",
]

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


def build_star(con, store_dir=OUTPUT_DIR):
    """Build the core star schema (source-of-truth layer) from the JSON stores."""
    for stmt in _split_statements(_render(_SCHEMA_PATH, store_dir)):
        con.execute(stmt)


def build_marts(con, store_dir=OUTPUT_DIR):
    """Build the derived marts layer as thin projections off the star.

    Each statement in marts.sql is a goal-oriented `CREATE OR REPLACE TABLE … AS
    SELECT` projection off the core star (see MART_VIEWS for the current set).
    """
    for stmt in _split_statements(_render(_MARTS_PATH, store_dir)):
        con.execute(stmt)


def load_warehouse(con, store_dir=OUTPUT_DIR):
    """Rebuild the full two-layer warehouse in ``con`` from the JSON stores.

    The core star and the marts layer build inside a single transaction: on any
    failure the prior warehouse is left untouched. The load is a full, idempotent
    rebuild and performs no API calls. Returns a dict of table name -> row count.
    """
    con.execute("BEGIN TRANSACTION")
    try:
        build_star(con, store_dir)
        build_marts(con, store_dir)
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
