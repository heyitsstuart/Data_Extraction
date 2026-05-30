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


class CVEStore:
    def __init__(self, backend: StoreBackend) -> None:
        self._backend = backend

    def append(
        self,
        cve_record: CVERecord,
        cpe_records: list[CPERecord],
        cvss_record: CVSSRecord,
    ) -> tuple[list[CVERecord], list[CPERecord], list[CVSSRecord]]:
        """Insert new CVE+CPEs+CVSS. Raises ValueError if cve_id already exists."""
        cves = self._backend.load_cves()
        cpes = self._backend.load_cpes()
        cvsss = self._backend.load_cvss()
        cve_id = cve_record["cve_id"]
        if any(c["cve_id"] == cve_id for c in cves):
            raise ValueError(f"CVE {cve_id} already exists in store")
        cves.append(cve_record)
        cpes.extend(cpe_records)
        if cvss_record is not None:
            cvsss.append(cvss_record)
        self._backend.save(cves, cpes, cvsss, timestamp=datetime.now(timezone.utc).isoformat())
        return cves, cpes, cvsss

    def replace(
        self,
        cve_record: CVERecord,
        cpe_records: list[CPERecord],
        cvss_record: CVSSRecord,
    ) -> tuple[list[CVERecord], list[CPERecord], list[CVSSRecord]]:
        """Replace existing CVE+CPEs+CVSS if strictly newer. Falls through to append
        if unknown. No-op (no write) if existing timestamp >= incoming."""
        cves = self._backend.load_cves()
        cpes = self._backend.load_cpes()
        cvsss = self._backend.load_cvss()
        cve_id = cve_record["cve_id"]
        idx = next((i for i, c in enumerate(cves) if c["cve_id"] == cve_id), None)
        if idx is None:
            cves.append(cve_record)
            cpes.extend(cpe_records)
            if cvss_record is not None:
                cvsss.append(cvss_record)
            self._backend.save(cves, cpes, cvsss, timestamp=datetime.now(timezone.utc).isoformat())
            return cves, cpes, cvsss
        if not _is_newer(cve_record, cves[idx]):
            return cves, cpes, cvsss
        cves[idx] = cve_record
        cpes = [c for c in cpes if c.get("cve_id") != cve_id]
        cpes.extend(cpe_records)
        cvss_idx = next((i for i, c in enumerate(cvsss) if c.get("cve_id") == cve_id), None)
        if cvss_record is not None:
            if cvss_idx is not None:
                cvsss[cvss_idx] = cvss_record
            else:
                cvsss.append(cvss_record)
        elif cvss_idx is not None:
            cvsss.pop(cvss_idx)
        self._backend.save(cves, cpes, cvsss, timestamp=datetime.now(timezone.utc).isoformat())
        return cves, cpes, cvsss

    def bulk_update(
        self,
        records: list[tuple[CVERecord, list[CPERecord], CVSSRecord]],
    ) -> tuple[list[CVERecord], list[CPERecord], list[CVSSRecord]]:
        """Apply a batch: one load + one save regardless of batch size.
        Appends unknowns, replaces knowns when strictly newer."""
        cves = self._backend.load_cves()
        cpes = self._backend.load_cpes()
        cvsss = self._backend.load_cvss()
        cve_index = {c["cve_id"]: i for i, c in enumerate(cves)}
        cvss_index = {c["cve_id"]: i for i, c in enumerate(cvsss)}
        for cve_record, cpe_records, cvss_record in records:
            cve_id = cve_record["cve_id"]
            if cve_id in cve_index:
                if not _is_newer(cve_record, cves[cve_index[cve_id]]):
                    continue
                cves[cve_index[cve_id]] = cve_record
                cpes = [c for c in cpes if c.get("cve_id") != cve_id]
                cpes.extend(cpe_records)
                if cvss_record is not None:
                    if cve_id in cvss_index:
                        cvsss[cvss_index[cve_id]] = cvss_record
                    else:
                        cvss_index[cve_id] = len(cvsss)
                        cvsss.append(cvss_record)
                elif cve_id in cvss_index:
                    cvsss.pop(cvss_index[cve_id])
                    cvss_index = {c["cve_id"]: i for i, c in enumerate(cvsss)}
            else:
                cve_index[cve_id] = len(cves)
                cves.append(cve_record)
                cpes.extend(cpe_records)
                if cvss_record is not None:
                    cvss_index[cve_id] = len(cvsss)
                    cvsss.append(cvss_record)
        self._backend.save(cves, cpes, cvsss, timestamp=datetime.now(timezone.utc).isoformat())
        return cves, cpes, cvsss
