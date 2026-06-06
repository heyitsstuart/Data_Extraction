"""Tests for the CPE dictionary store (filesystem, no network)."""

import json

import jsonschema
import pytest

from src.store.cpe_dictionary_store import (
    FILENAME,
    CPEDictionaryStore,
    to_dictionary_record,
)

_SYNCOPE = "cpe:2.3:a:apache:syncope:*:*:*:*:*:*:*:*"
_TOMCAT = "cpe:2.3:a:apache:tomcat:9.0:*:*:*:*:*:*:*"


def test_to_dictionary_record_normalizes_identity():
    record = to_dictionary_record(_SYNCOPE, "Apache Syncope", False)
    assert record["cpe_name"] == _SYNCOPE
    assert record["part"] == "APPLICATION"
    assert record["vendor"] == "apache"
    assert record["product"] == "syncope"
    assert record["version"] == "ANY"
    assert record["title"] == "Apache Syncope"
    assert record["is_deprecated"] is False


def test_to_dictionary_record_returns_none_for_unparseable_name():
    assert to_dictionary_record(12345, "x", False) is None


def test_load_is_empty_when_absent(tmp_path):
    store = CPEDictionaryStore(str(tmp_path))
    assert store.load() == []
    assert store.known_names() == set()


def test_upsert_persists_and_round_trips(tmp_path):
    store = CPEDictionaryStore(str(tmp_path))
    store.upsert([to_dictionary_record(_SYNCOPE, "Apache Syncope", False)])

    on_disk = json.loads((tmp_path / FILENAME).read_text(encoding="utf-8"))
    assert len(on_disk) == 1
    assert on_disk[0]["title"] == "Apache Syncope"
    # A fresh store instance reads the same data back.
    assert CPEDictionaryStore(str(tmp_path)).known_names() == {_SYNCOPE}


def test_upsert_replaces_existing_name_and_appends_new(tmp_path):
    store = CPEDictionaryStore(str(tmp_path))
    store.upsert([to_dictionary_record(_SYNCOPE, "Old Title", False)])
    merged = store.upsert([
        to_dictionary_record(_SYNCOPE, "Apache Syncope", True),  # replace by name
        to_dictionary_record(_TOMCAT, "Apache Tomcat", False),   # append new
    ])

    by_name = {r["cpe_name"]: r for r in merged}
    assert len(merged) == 2
    assert by_name[_SYNCOPE]["title"] == "Apache Syncope"
    assert by_name[_SYNCOPE]["is_deprecated"] is True
    assert by_name[_TOMCAT]["title"] == "Apache Tomcat"


def test_upsert_validates_before_write(tmp_path):
    store = CPEDictionaryStore(str(tmp_path))
    bad = to_dictionary_record(_SYNCOPE, "x", False)
    bad["is_deprecated"] = "yes"  # schema requires a boolean

    with pytest.raises(jsonschema.ValidationError):
        store.upsert([bad])
    # Nothing was written — the validation gate ran before the atomic write.
    assert not (tmp_path / FILENAME).exists()
