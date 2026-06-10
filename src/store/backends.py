import json
import os
from datetime import datetime, timezone

from .cve_store import CPERecord, CVERecord, CVSSRecord
from ..logging_config import get_logger

logger = get_logger(__name__)


class FilesystemBackend:
    """Production backend. All os.path / json.dump calls live here."""

    def __init__(self, directory: str, clock=None) -> None:
        self._dir = directory
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def load_cves(self) -> list[CVERecord]:
        records = self._load_file(os.path.join(self._dir, "cve_store.json"))
        for rec in records:
            rec.pop("cpes", None)
        return records

    def load_cpes(self) -> list[CPERecord]:
        return self._load_file(os.path.join(self._dir, "cpe_store.json"))

    def load_cvss(self) -> list[CVSSRecord]:
        return self._load_file(os.path.join(self._dir, "cvss_store.json"))

    def save(
        self,
        cves: list[CVERecord],
        cpes: list[CPERecord],
        cvsss: list[CVSSRecord],
        *,
        timestamp: str,
    ) -> None:
        cve_path = os.path.join(self._dir, "cve_store.json")
        cpe_path = os.path.join(self._dir, "cpe_store.json")
        cvss_path = os.path.join(self._dir, "cvss_store.json")

        for path, data in [
            (cve_path, cves),
            (cpe_path, cpes),
            (cvss_path, cvsss),
        ]:
            temp = path + ".tmp"
            with open(temp, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            os.replace(temp, path)

        checkpoint_path = os.path.join(self._dir, "checkpoint.json")
        with open(checkpoint_path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "lastUpdatedAt": timestamp,
                    "totalCVEs": len(cves),
                    "totalCPEs": len(cpes),
                    "totalCVSS": len(cvsss),
                },
                f,
                indent=2,
            )

    def _load_file(self, path: str) -> list:
        if os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as f:
                    content = f.read().strip()
                    if content:
                        return json.loads(content)
            except (json.JSONDecodeError, OSError) as e:
                logger.warning("could not read %s: %s. Starting fresh.", path, e)
        return []


class InMemoryBackend:
    """Test double. No filesystem, no temp paths, no monkeypatching."""

    def __init__(
        self,
        cves: list[CVERecord] | None = None,
        cpes: list[CPERecord] | None = None,
        cvsss: list[CVSSRecord] | None = None,
    ) -> None:
        self._cves: list[CVERecord] = list(cves) if cves is not None else []
        self._cpes: list[CPERecord] = list(cpes) if cpes is not None else []
        self._cvsss: list[CVSSRecord] = list(cvsss) if cvsss is not None else []
        self.saved_calls: list[dict] = []

    def load_cves(self) -> list[CVERecord]:
        return list(self._cves)

    def load_cpes(self) -> list[CPERecord]:
        return list(self._cpes)

    def load_cvss(self) -> list[CVSSRecord]:
        return list(self._cvsss)

    def save(
        self,
        cves: list[CVERecord],
        cpes: list[CPERecord],
        cvsss: list[CVSSRecord],
        *,
        timestamp: str,
    ) -> None:
        self._cves = list(cves)
        self._cpes = list(cpes)
        self._cvsss = list(cvsss)
        self.saved_calls.append(
            {"cves": list(cves), "cpes": list(cpes), "cvsss": list(cvsss), "timestamp": timestamp}
        )
