"""Union the legacy JSON stores into silver (issue 006).

A mass-modification sweep (issue 004) is large but rarely literally 100%; any CVE the
modified-feed bootstrap did not re-emit is already present in the legacy JSON stores
from the prior month of running. This module folds those CVEs into silver so coverage
is complete.

Unlike :mod:`src.silver.transform`, which maps a *raw* NVD envelope, the legacy stores
hold records that are *already transformed* — the very shape the gold loader reads
today (``cve_store.json`` / ``cpe_store.json`` / ``cvss_store.json``). So this is a
near-direct rename into the typed silver record sets, with two deliberate differences:

* legacy ``cpe_store`` rows carry the eight CPE identity fields but **no** ``criteria``
  string (criteria is only captured by the bronze sweep), so silver ``cpe_match`` rows
  sourced here have ``criteria = None`` — expected, and completed later by harvest;
* every child row (cpe_match / cvss / reference / cwe) is stamped with its parent CVE's
  published ``month`` so it lands in the same partition the writer expects.

The actual upsert is delegated to the existing :func:`src.silver.writer.write_silver`,
which already dedupes by ``cve_id`` and applies replace-if-newer across all five tables
— so a CVE already present in silver from bronze is not duplicated, and the newer
record wins (ties keep the stored bronze row, preserving its criteria).
"""

import argparse

from ..config.config import OUTPUT_DIR, SILVER_DIR
from ..logging_config import configure_logging, get_logger
from ..ledger.runs_ledger import RunsLedger
from ..store.backends import FilesystemBackend
from .transform import SILVER_TABLES, SilverRecords, _published_month, _CPE_IDENTITY
from .writer import write_silver

logger = get_logger(__name__)

# Stage name recorded in the runs ledger for a legacy -> silver union run.
LEDGER_STAGE = "silver_legacy_union"


def transform_legacy_records(cves, cpes, cvss):
    """Map the legacy store record lists into a single :class:`SilverRecords`.

    Pure: reads the inputs without mutating them and returns freshly-built rows. The
    parent CVE's published month is stamped on every child row; a child whose
    ``cve_id`` has no parent CVE is stamped ``"unknown"`` (and will be dropped by the
    writer, which keys on the CVE list).
    """
    rec = SilverRecords()
    month_by_cve = {}
    for c in cves:
        cve_id = c["cve_id"]
        month = _published_month(c.get("published"))
        month_by_cve[cve_id] = month
        rec.cve.append({
            "cve_id": cve_id,
            "description": c.get("descriptions"),
            "published": c.get("published"),
            "last_modified": c.get("last_modified"),
            "vuln_status": c.get("vuln_status"),
            "source_identifier": c.get("source_identifier"),
            "month": month,
        })

        for r in c.get("references") or []:
            if not r.get("url"):
                continue
            rec.reference.append({"cve_id": cve_id, "url": r["url"],
                                  "source": r.get("source"), "tags": r.get("tags") or [],
                                  "month": month})

        for w in c.get("cwe") or []:
            if not w.get("cwe_id"):
                continue
            rec.cwe.append({"cve_id": cve_id, "cwe_id": w["cwe_id"],
                            "cwe_type": w.get("type"), "month": month})

    for m in cpes:
        cve_id = m["cve_id"]
        row = {"cve_id": cve_id, "criteria": None}
        row.update({f: m.get(f) for f in _CPE_IDENTITY})
        row.update({
            "version_start_including": m.get("version_start_including"),
            "version_start_excluding": m.get("version_start_excluding"),
            "version_end_including": m.get("version_end_including"),
            "version_end_excluding": m.get("version_end_excluding"),
            "is_vulnerable": m.get("is_vulnerable"),
            "month": month_by_cve.get(cve_id, "unknown"),
        })
        rec.cpe_match.append(row)

    for v in cvss:
        rec.cvss.append({**v, "month": month_by_cve.get(v["cve_id"], "unknown")})

    return rec


def union_legacy_into_silver(*, backend, silver_root=SILVER_DIR, ledger=None):
    """Fold the legacy stores read through ``backend`` into the silver tier.

    Loads the three legacy stores, maps them with :func:`transform_legacy_records`, and
    upserts via :func:`src.silver.writer.write_silver` — which dedupes by ``cve_id`` and
    keeps the newer record, so a CVE already in silver from bronze is not duplicated.
    When a :class:`~src.ledger.runs_ledger.RunsLedger` is supplied the run is recorded
    (one row). Returns a summary dict of the counts read, produced, and written.
    """
    cves = backend.load_cves()
    cpes = backend.load_cpes()
    cvss = backend.load_cvss()
    rows_in = len(cves) + len(cpes) + len(cvss)
    logger.info("legacy union: read %d cve, %d cpe, %d cvss rows from legacy stores",
                len(cves), len(cpes), len(cvss))

    records = transform_legacy_records(cves, cpes, cvss)
    rows_out = sum(len(getattr(records, t)) for t in SILVER_TABLES)

    def _run():
        written = write_silver(records, silver_root=silver_root)
        return {
            "cve_in": len(cves), "cpe_in": len(cpes), "cvss_in": len(cvss),
            "rows_in": rows_in, "rows_out": rows_out,
            "partitions_written": len(written),
        }

    if ledger is None:
        return _run()
    with ledger.run(stage=LEDGER_STAGE) as handle:
        summary = _run()
        handle.rows_in = rows_in
        handle.rows_written = rows_out
        handle.pages = summary["partitions_written"]
        logger.info("legacy union: wrote %d partition(s) (rows_out=%d) — note: legacy "
                    "cpe rows have null criteria, completed later by harvest",
                    summary["partitions_written"], rows_out)
        return summary


def build_parser():
    parser = argparse.ArgumentParser(
        prog="python -m src.silver",
        description="Union the legacy JSON stores into the silver tier (issue 006): map "
                    "the already-transformed legacy records into the typed silver shape "
                    "and upsert them, deduping by cve_id (newer wins) so CVEs the bronze "
                    "sweep missed still land. Legacy cpe rows have null criteria, "
                    "completed later by harvest.",
    )
    parser.add_argument(
        "--processed-dir", default=OUTPUT_DIR,
        help="Directory holding the legacy JSON stores (default: %(default)s).",
    )
    parser.add_argument(
        "--silver-root", default=SILVER_DIR,
        help="Silver tier root to upsert into (default: %(default)s).",
    )
    return parser


def main(argv=None, *, union=union_legacy_into_silver,
         backend_factory=FilesystemBackend, ledger_factory=RunsLedger):
    """``python -m src.silver`` — run the legacy -> silver union, recorded to the ledger."""
    args = build_parser().parse_args(argv)
    configure_logging()

    backend = backend_factory(args.processed_dir)
    ledger = ledger_factory()
    logger.info("legacy union launch: processed_dir=%s silver_root=%s",
                args.processed_dir, args.silver_root)
    summary = union(backend=backend, silver_root=args.silver_root, ledger=ledger)

    print(f"Legacy union complete — read {summary['cve_in']} cve / {summary['cpe_in']} "
          f"cpe / {summary['cvss_in']} cvss; produced {summary['rows_out']} silver rows "
          f"across {summary['partitions_written']} partition(s). Recorded to the runs "
          f"ledger. (Legacy cpe rows have null criteria — completed later by harvest.)")
    return 0
