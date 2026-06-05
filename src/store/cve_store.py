from datetime import datetime, timezone
from typing import Protocol, runtime_checkable

from ..transform.merger import _compare_timestamps, _get_timestamp

CVERecord = dict
CPERecord = dict
CVSSRecord = dict


@runtime_checkable
class StoreBackend(Protocol):
    def load_cves(self) -> list[CVERecord]: ...
    def load_cpes(self) -> list[CPERecord]: ...
    def load_cvss(self) -> list[CVSSRecord]: ...
    def save(
        self,
        cves: list[CVERecord],
        cpes: list[CPERecord],
        cvsss: list[CVSSRecord],
        *,
        timestamp: str,
    ) -> None: ...


def _is_newer(incoming: CVERecord, existing: CVERecord) -> bool:
    return _compare_timestamps(_get_timestamp(incoming), _get_timestamp(existing)) > 0


def _stamp_first_ingested(record: CVERecord, existing: CVERecord | None, now: str) -> None:
    """Set ``first_ingested`` set-once on ``record``.

    Preserves the existing record's stamp when one is present (so later, newer
    replacements never overwrite it); otherwise stamps ``now`` on first sight
    (or first re-sight of a record that predates this tracking). Mutates in place.
    """
    if existing is not None and existing.get("first_ingested"):
        record["first_ingested"] = existing["first_ingested"]
    elif not record.get("first_ingested"):
        record["first_ingested"] = now


def _as_cvss_list(cvss_records) -> list[CVSSRecord]:
    """Normalize the CVSS argument to a list.

    A CVE now carries multiple CVSS records (one per version x scorer). For
    backward compatibility ``None`` becomes ``[]`` and a single dict becomes a
    one-element list.
    """
    if cvss_records is None:
        return []
    if isinstance(cvss_records, dict):
        return [cvss_records]
    return list(cvss_records)


class CVEStore:
    def __init__(self, backend: StoreBackend) -> None:
        self._backend = backend

    def append(
        self,
        cve_record: CVERecord,
        cpe_records: list[CPERecord],
        cvss_records: list[CVSSRecord],
    ) -> tuple[list[CVERecord], list[CPERecord], list[CVSSRecord]]:
        """Insert new CVE+CPEs+CVSS. Raises ValueError if cve_id already exists.

        ``cvss_records`` is the CVE's full set of CVSS records (one per
        version x scorer); ``None`` or a bare dict are also accepted.
        """
        cves = self._backend.load_cves()
        cpes = self._backend.load_cpes()
        cvsss = self._backend.load_cvss()
        cve_id = cve_record["cve_id"]
        if any(c["cve_id"] == cve_id for c in cves):
            raise ValueError(f"CVE {cve_id} already exists in store")
        now = datetime.now(timezone.utc).isoformat()
        _stamp_first_ingested(cve_record, None, now)
        cves.append(cve_record)
        cpes.extend(cpe_records)
        cvsss.extend(_as_cvss_list(cvss_records))
        self._backend.save(cves, cpes, cvsss, timestamp=now)
        return cves, cpes, cvsss

    def replace(
        self,
        cve_record: CVERecord,
        cpe_records: list[CPERecord],
        cvss_records: list[CVSSRecord],
    ) -> tuple[list[CVERecord], list[CPERecord], list[CVSSRecord]]:
        """Replace existing CVE+CPEs+CVSS if strictly newer. Falls through to append
        if unknown. No-op (no write) if existing timestamp >= incoming.

        A replacement evicts all of the CVE's prior CPE and CVSS rows before
        adding the incoming sets, mirroring the CPE handling.
        """
        cves = self._backend.load_cves()
        cpes = self._backend.load_cpes()
        cvsss = self._backend.load_cvss()
        cve_id = cve_record["cve_id"]
        now = datetime.now(timezone.utc).isoformat()
        idx = next((i for i, c in enumerate(cves) if c["cve_id"] == cve_id), None)
        if idx is None:
            _stamp_first_ingested(cve_record, None, now)
            cves.append(cve_record)
            cpes.extend(cpe_records)
            cvsss.extend(_as_cvss_list(cvss_records))
            self._backend.save(cves, cpes, cvsss, timestamp=now)
            return cves, cpes, cvsss
        if not _is_newer(cve_record, cves[idx]):
            return cves, cpes, cvsss
        _stamp_first_ingested(cve_record, cves[idx], now)
        cves[idx] = cve_record
        cpes = [c for c in cpes if c.get("cve_id") != cve_id]
        cpes.extend(cpe_records)
        cvsss = [c for c in cvsss if c.get("cve_id") != cve_id]
        cvsss.extend(_as_cvss_list(cvss_records))
        self._backend.save(cves, cpes, cvsss, timestamp=now)
        return cves, cpes, cvsss

    def bulk_update(
        self,
        records: list[tuple[CVERecord, list[CPERecord], list[CVSSRecord]]],
    ) -> tuple[list[CVERecord], list[CPERecord], list[CVSSRecord]]:
        """Apply a batch: one load + one save regardless of batch size.
        Appends unknowns, replaces knowns when strictly newer. A replacement
        evicts all of the CVE's prior CPE and CVSS rows before re-adding."""
        cves = self._backend.load_cves()
        cpes = self._backend.load_cpes()
        cvsss = self._backend.load_cvss()
        now = datetime.now(timezone.utc).isoformat()
        cve_index = {c["cve_id"]: i for i, c in enumerate(cves)}
        for cve_record, cpe_records, cvss_records in records:
            cve_id = cve_record["cve_id"]
            if cve_id in cve_index:
                existing = cves[cve_index[cve_id]]
                if not _is_newer(cve_record, existing):
                    continue
                _stamp_first_ingested(cve_record, existing, now)
                cves[cve_index[cve_id]] = cve_record
                cpes = [c for c in cpes if c.get("cve_id") != cve_id]
                cpes.extend(cpe_records)
                cvsss = [c for c in cvsss if c.get("cve_id") != cve_id]
                cvsss.extend(_as_cvss_list(cvss_records))
            else:
                _stamp_first_ingested(cve_record, None, now)
                cve_index[cve_id] = len(cves)
                cves.append(cve_record)
                cpes.extend(cpe_records)
                cvsss.extend(_as_cvss_list(cvss_records))
        self._backend.save(cves, cpes, cvsss, timestamp=now)
        return cves, cpes, cvsss
