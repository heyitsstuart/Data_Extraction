"""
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
"""

import requests
from datetime import datetime, timedelta
import time
import os
import dotenv

dotenv.load_dotenv()

API_URL = os.getenv("NVD_API_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0/")
API_KEY = os.getenv("NVD_API_KEY", "")

headers = {"apiKey": API_KEY}

params = {
    "pubStartDate": "2026-05-18T20:00:00.000",
    "pubEndDate": "2026-05-19T00:00:00.000",
    "resultsPerPage": 50,
    "startIndex": 0,
}

response = requests.get(API_URL, params=params, headers=headers)

if response.status_code == 200:
    data = response.json()
    print(data)
else:
    print("Failed")
