"""Pure bronze->silver transform (issue 005, slice 1).

Maps a raw NVD vulnerability envelope (exactly as bronze lands it) into the typed
silver record sets — **cve**, **cpe_match**, **cvss**, **reference**, **cwe** —
deterministically and with no side effects (no disk, no network, no clock). The
silver writer (slice 2) merges these into month-partitioned Parquet.

Rather than re-deriving logic, this reuses the existing, tested transform stages so
silver mirrors today's store semantics exactly:

* :func:`src.extract.cve_api._transform_cve` maps the raw envelope to the internal
  schema (cleaning the description, extracting references, exploding CWEs);
* :func:`src.transform.cpe_extractor.extract_cpes` reads the vulnerable CPE matches
  and their version windows, and :func:`src.transform.normalizer.normalize_cpe_string`
  parses each ``criteria`` into the eight identity fields;
* :func:`src.transform.cvss_extractor.extract_cvss` flattens the metric arrays to one
  record per (version x scorer).

Every row is stamped with ``month`` — the parent CVE's published month (``YYYY-MM``,
or ``"unknown"``) — so each dataset is independently month-partitionable and an update
to a CVE rewrites only that month's partition.

Malformed payloads (not a dict, no ``cve``, or no CVE id) cannot form a natural key,
so :func:`transform_payload` rejects them; :func:`transform_batch` quarantines them to
a rejects list instead of failing the whole batch.
"""

from dataclasses import dataclass, field
from datetime import datetime

from ..extract.cve_api import _transform_cve
from ..transform.cpe_extractor import extract_cpes
from ..transform.cvss_extractor import extract_cvss
from ..transform.normalizer import normalize_cpe_string
from ..logging_config import get_logger

logger = get_logger(__name__)

# The silver record sets, in dependency order (cve first). Used to iterate datasets
# generically in the writer and the tests.
SILVER_TABLES = ("cve", "cpe_match", "cvss", "reference", "cwe")

# The eight normalized CPE identity fields lifted from each criteria string.
_CPE_IDENTITY = ("part", "vendor", "product", "version", "update", "edition",
                 "target_software", "target_hardware")


@dataclass
class SilverRecords:
    """The typed silver rows produced from one or more raw payloads, by table."""

    cve: list = field(default_factory=list)
    cpe_match: list = field(default_factory=list)
    cvss: list = field(default_factory=list)
    reference: list = field(default_factory=list)
    cwe: list = field(default_factory=list)

    def extend(self, other):
        for table in SILVER_TABLES:
            getattr(self, table).extend(getattr(other, table))


class MalformedPayload(ValueError):
    """A raw payload that cannot be transformed (no ``cve`` / no CVE id)."""


def _published_month(published):
    """The ``YYYY-MM`` partition for a CVE's published date, or ``"unknown"``."""
    if published:
        try:
            return datetime.fromisoformat(published.replace("Z", "+00:00")).strftime("%Y-%m")
        except ValueError:
            pass
    return "unknown"


def transform_payload(envelope):
    """Transform one raw NVD envelope into a :class:`SilverRecords` (raises if malformed).

    Pure: reads ``envelope`` without mutating it and returns freshly-built rows.
    """
    if not isinstance(envelope, dict) or not isinstance(envelope.get("cve"), dict):
        raise MalformedPayload("payload has no 'cve' object")
    if not envelope["cve"].get("id"):
        raise MalformedPayload("payload has no CVE id")

    internal = _transform_cve(envelope)
    cve_id = internal["cve_id"]
    month = _published_month(internal["published"])

    rec = SilverRecords()
    rec.cve.append({
        "cve_id": cve_id,
        "description": internal["descriptions"],
        "published": internal["published"],
        "last_modified": internal["last_modified"],
        "vuln_status": internal["vuln_status"],
        "source_identifier": internal["source_identifier"],
        "month": month,
    })

    for m in extract_cpes(internal):
        ident = normalize_cpe_string(m["criteria"], m["vulnerable"]) or {}
        row = {"cve_id": cve_id, "criteria": m["criteria"]}
        row.update({f: ident.get(f) for f in _CPE_IDENTITY})
        row.update({
            "version_start_including": m["version_start_including"],
            "version_start_excluding": m["version_start_excluding"],
            "version_end_including": m["version_end_including"],
            "version_end_excluding": m["version_end_excluding"],
            "is_vulnerable": m["vulnerable"],
            "month": month,
        })
        rec.cpe_match.append(row)

    for c in extract_cvss(internal):
        rec.cvss.append({**c, "month": month})

    for r in internal["references"]:
        rec.reference.append({"cve_id": cve_id, "url": r["url"], "source": r["source"],
                              "tags": r["tags"], "month": month})

    for w in internal["cwe"]:
        rec.cwe.append({"cve_id": cve_id, "cwe_id": w["cwe_id"], "cwe_type": w["type"],
                        "month": month})

    return rec


def transform_batch(envelopes):
    """Transform many raw payloads, quarantining malformed ones.

    Returns ``(records, rejects)`` where ``records`` is a single merged
    :class:`SilverRecords` for every good payload and ``rejects`` is a list of
    ``{"reason", "cve_id", "payload"}`` for each payload that could not be transformed
    — so one bad record never blocks an otherwise-good batch from landing.
    """
    records = SilverRecords()
    rejects = []
    for envelope in envelopes:
        try:
            records.extend(transform_payload(envelope))
        except Exception as exc:  # malformed payload or an unexpected transform failure
            cve_id = None
            if isinstance(envelope, dict) and isinstance(envelope.get("cve"), dict):
                cve_id = envelope["cve"].get("id")
            rejects.append({"reason": str(exc), "cve_id": cve_id, "payload": envelope})
            logger.warning("silver transform: quarantined payload (cve_id=%s): %s",
                           cve_id, exc)
    if rejects:
        logger.warning("silver transform: %d payload(s) quarantined this batch", len(rejects))
    return records, rejects
