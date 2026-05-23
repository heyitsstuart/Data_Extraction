import json
import os
from datetime import datetime

from .cve_store import CPERecord, CVERecord


class FilesystemBackend:
    """Production backend. All os.path / json.dump calls live here."""

    def __init__(self, directory: str, clock=None) -> None:
        self._dir = directory
        self._clock = clock or datetime.utcnow

    def load_cves(self) -> list[CVERecord]:
        records = self._load_file(os.path.join(self._dir, "cve_store.json"))
        for rec in records:
            rec.pop("cpes", None)
        return records

    def load_cpes(self) -> list[CPERecord]:
        return self._load_file(os.path.join(self._dir, "cpe_store.json"))

    def save(
        self,
        cves: list[CVERecord],
        cpes: list[CPERecord],
        *,
        timestamp: str,
    ) -> None:
        cve_path = os.path.join(self._dir, "cve_store.json")
        cpe_path = os.path.join(self._dir, "cpe_store.json")
        temp_cve = cve_path + ".tmp"
        temp_cpe = cpe_path + ".tmp"

        with open(temp_cve, "w") as f:
            json.dump(cves, f, indent=2)
        with open(temp_cpe, "w") as f:
            json.dump(cpes, f, indent=2)
        os.replace(temp_cve, cve_path)
        os.replace(temp_cpe, cpe_path)

        checkpoint_path = os.path.join(self._dir, "checkpoint.json")
        with open(checkpoint_path, "w") as f:
            json.dump(
                {
                    "lastUpdatedAt": timestamp,
                    "totalCVEs": len(cves),
                    "totalCPEs": len(cpes),
                },
                f,
                indent=2,
            )

    def _load_file(self, path: str) -> list:
        if os.path.exists(path):
            try:
                with open(path) as f:
                    content = f.read().strip()
                    if content:
                        return json.loads(content)
            except (json.JSONDecodeError, OSError) as e:
                print(f"Warning: could not read {path}: {e}. Starting fresh.")
        return []


class InMemoryBackend:
    """Test double. No filesystem, no temp paths, no monkeypatching."""

    def __init__(
        self,
        cves: list[CVERecord] | None = None,
        cpes: list[CPERecord] | None = None,
    ) -> None:
        self._cves: list[CVERecord] = list(cves) if cves is not None else []
        self._cpes: list[CPERecord] = list(cpes) if cpes is not None else []
        self.saved_calls: list[dict] = []

    def load_cves(self) -> list[CVERecord]:
        return list(self._cves)

    def load_cpes(self) -> list[CPERecord]:
        return list(self._cpes)

    def save(
        self,
        cves: list[CVERecord],
        cpes: list[CPERecord],
        *,
        timestamp: str,
    ) -> None:
        self._cves = list(cves)
        self._cpes = list(cpes)
        self.saved_calls.append(
            {"cves": list(cves), "cpes": list(cpes), "timestamp": timestamp}
        )
