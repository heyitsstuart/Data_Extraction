"""Persistence for the harvested NVD CPE dictionary.

A small, append/upsert-by-name store for slow-changing reference data: one record
per harvested CPE name carrying the human-readable ``title``, the ``is_deprecated``
flag, and the **same 8 normalized identity fields** as ``cpe_store``. The identity
fields are denormalized onto each record so the warehouse can recompute the
``cpe_dim`` md5 key in pure SQL and join titles on at load time — the load never
calls the API (see ``schema.sql``).

Records are keyed by the full ``cpe_name`` (the dictionary's natural key, used to
decide what still needs harvesting). Distinct names can normalize to the same
identity; the warehouse collapses those per ``cpe_key`` at join time.
"""

import json
import os

from ..transform.normalizer import normalize_cpe_string
from ..logging_config import get_logger

logger = get_logger(__name__)

try:
    import jsonschema
except ImportError:  # pragma: no cover - exercised only when the dep is absent
    jsonschema = None

FILENAME = "cpe_dictionary_store.json"
SCHEMA_FILE = "cpe_dictionary_schema.json"


def to_dictionary_record(cpe_name, title, deprecated):
    """Build a dictionary-store record from a harvested entry.

    Normalizes ``cpe_name`` into the 8 identity fields (same rules as ``cpe_store``)
    and attaches ``title`` / ``is_deprecated``. Returns ``None`` when the name cannot
    be parsed, so the caller can skip it.
    """
    identity = normalize_cpe_string(cpe_name)
    if identity is None:
        return None
    return {
        "cpe_name": cpe_name,
        **identity,
        "title": title,
        "is_deprecated": bool(deprecated),
    }


def _load_schema():
    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    with open(os.path.join(base_dir, SCHEMA_FILE), encoding="utf-8") as f:
        return json.load(f)


class CPEDictionaryStore:
    """File-backed CPE dictionary store, upserting records by ``cpe_name``."""

    def __init__(self, directory, *, validate=True):
        self._dir = directory
        self._path = os.path.join(directory, FILENAME)
        self._validate = validate

    def load(self):
        """Return all stored records (``[]`` when the store is absent or empty)."""
        if not os.path.exists(self._path):
            return []
        try:
            with open(self._path, encoding="utf-8") as f:
                content = f.read().strip()
                return json.loads(content) if content else []
        except (json.JSONDecodeError, OSError) as e:
            logger.warning("could not read %s: %s. Starting fresh.", self._path, e)
            return []

    def known_names(self):
        """Set of ``cpe_name`` values already harvested (the harvest skip-list)."""
        return {r["cpe_name"] for r in self.load() if r.get("cpe_name")}

    def upsert(self, records):
        """Merge ``records`` into the store by ``cpe_name`` and write atomically.

        Each record is schema-validated before any write (a pre-write gate, unless
        the store was constructed with ``validate=False``). Existing names are
        replaced with the incoming record; new names are appended. Returns the full
        merged list.
        """
        records = list(records)
        if self._validate and jsonschema is not None:
            schema = _load_schema()
            for record in records:
                jsonschema.validate(record, schema)

        merged = {r["cpe_name"]: r for r in self.load()}
        for record in records:
            merged[record["cpe_name"]] = record
        out = list(merged.values())

        os.makedirs(self._dir, exist_ok=True)
        temp = self._path + ".tmp"
        with open(temp, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=2, ensure_ascii=False)
        os.replace(temp, self._path)
        return out
