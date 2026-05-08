import pytest
from src.extract.cve_api import fetch_published_cves, fetch_modified_cves
from src.transform.merger import merge_cve_records
from src.transform.cpe_extractor import extract_cpes, is_vulnerable
from src.transform.normalizer import normalize_cpe_string


@pytest.fixture
def sample_cve():
    return {
        "cve_id": "CVE-2023-1234",
        "description": "Sample vulnerability",
        "configurations": {
            "nodes": [
                {
                    "cpeMatch": {
                        "cpeItems": [
                            {
                                "part": "a",
                                "vendor": "microsoft",
                                "product": "windows_10",
                                "version": "10.0.19045",
                                "vulnerable": True,
                            }
                        ]
                    }
                }
            ]
        },
    }


def test_cve_extraction(sample_cve):
    result = extract_cpes(sample_cve)
    assert len(result) == 1
    assert result[0]["part"] == "a"


def test_cpe_normalization(sample_cve):
    cpe = sample_cve["configurations"]["nodes"][0]["cpeMatch"]["cpeItems"][0]
    result = normalize_cpe_string(cpe)

    assert result["part"] == "APPLICATION"
    assert result["vendor"] == "microsoft"
    assert result["product"] == "windows 10"
    assert result["version"] == "10.0.19045"
