import requests
import time
import subprocess  # Now using subprocess instead of os.system
from dotenv import load_dotenv
import os
# from datetime import datetime, timedelta


class NVDExtractor:
    def __init__(self):
        load_dotenv()
        self.api_key = os.getenv("NVD_API_KEY")
        self.base_url = "https://services.nvd.nist.gov/rest/json/"
        self.headers = self._get_headers()
        self.request_delay = 6  # Seconds between requests

    def _get_headers(self):
        headers = {
            "User-Agent": "NVD-Extractor/1.0 (https://example.com; contact@example.com)",
            "Accept": "application/json"
        }
        if self.api_key:
            headers["apiKey"] = self.api_key
        return headers

    def _request_with_retry(self, endpoint, params=None, max_retries=3):
        """Make HTTP request with retry logic for rate limits and transient errors."""
        for attempt in range(max_retries):
            try:
                response = requests.get(
                    f"{self.base_url}{endpoint}", headers=self.headers, params=params
                )

                # 200 OK - success
                if response.status_code == 200:
                    return response.json()

                # 403 - Authentication required
                elif response.status_code == 403:
                    print("Authentication required. Check your API key in .env file")
                    return None

                # 429 - Rate limiting
                elif response.status_code == 429:
                    retry_after = int(response.headers.get("Retry-After", 10))
                    print(f"Rate limit hit. Waiting {retry_after} seconds... (Attempt {attempt+1}/{max_retries})")
                    time.sleep(min(retry_after, 5))  # Cap wait time to avoid long delays
                    continue  # Retry

                # Other HTTP errors
                else:
                    print(f"Error {response.status_code}: {response.text}")
                    return None

            except Exception as e:
                print(f"Request failed: {str(e)} (Attempt {attempt+1}/{max_retries})")
                if attempt == max_retries - 1:
                    return None
                time.sleep(2 ** attempt)  # Exponential backoff

        return None

    def make_request(self, endpoint, params=None):
        """Wrapper for make_request that uses retry logic."""
        return self._request_with_retry(endpoint, params)

    def get_cves(self, limit=50, date_range=None):
        params = {"resultsPerPage": limit}
        if date_range:
            params["pubStartDate"] = date_range[0]
            params["pubEndDate"] = date_range[1]

        print("Fetching CVE data...")
        response = self.make_request("cves/2.0", params)
        return response.get("vulnerabilities", []) if response else []

    def get_cpes(
        self,
        limit=50,
        keywords=None,
        exact_match=False,
        cpe_criteria=None,
        date_range=None,
    ):
        params = {"resultsPerPage": limit}

        if keywords:
            params["keywordSearch"] = keywords
            # Fix: Use 1 instead of "true" to match API's expectation (integer flag)
            if exact_match:
                params["keywordExactMatch"] = 1  # Changed from "true" to 1

        if cpe_criteria:
            params["matchCriteriaId"] = cpe_criteria

        if date_range:
            params["pubStartDate"] = date_range[0]
            params["pubEndDate"] = date_range[1]

        print("Fetching CPE data...")
        response = self.make_request("cpes/2.0", params)
        return response.get("products", []) if response else []

    def save_data(self, data, data_type, timestamp):
        from .file_operations import write_json

        write_json(data, data_type, timestamp)

    @staticmethod
    def _normalize_cpe_component(component: str) -> str:
        """Normalize a single CPE component according to CPEs.md rules.
        - '*'  -> 'ANY'
        - '-'  -> 'NA'
        - '_'  -> ' ' (space)
        """
        if component == "*":
            return "ANY"
        if component == "-":
            return "NA"
        return component.replace("_", " ")

    @staticmethod
    def parse_cpe_string(cpe_str: str) -> dict:
        """Parse a CPE 2.3 string into a dictionary of fields.
        Returns a dict with keys: part, vendor, product, version, update,
        edition, target_software, target_hardware.
        """
        parts = cpe_str.split(":")
        # Expected at least 12 parts (cpe,2.3,part,...,target_hardware)
        if len(parts) < 12:
            return {}
        # Indexes per CPE spec
        part = NVDExtractor._normalize_cpe_component(parts[2])
        vendor = NVDExtractor._normalize_cpe_component(parts[3])
        product = NVDExtractor._normalize_cpe_component(parts[4])
        version = NVDExtractor._normalize_cpe_component(parts[5])
        update = NVDExtractor._normalize_cpe_component(parts[6])
        edition = NVDExtractor._normalize_cpe_component(parts[7])
        # parts[8] and [9] are language and sw_edition – skipped per guidelines
        target_software = NVDExtractor._normalize_cpe_component(parts[10])
        target_hardware = NVDExtractor._normalize_cpe_component(parts[11])
        return {
            "part": part,
            "vendor": vendor,
            "product": product,
            "version": version,
            "update": update,
            "edition": edition,
            "target_software": target_software,
            "target_hardware": target_hardware,
        }

    @staticmethod
    def extract_cpes_from_cve(cve_item: dict) -> list:
        """Extract CPE records from a CVE entry.
        Handles both node‑based and direct cpeMatch structures.
        Returns a list of dicts with the CVE ID and parsed CPE fields.
        """
        cve_id = cve_item.get("cve", {}).get("id")
        if not cve_id:
            return []
        cpes = []
        configurations = cve_item.get("cve", {}).get("configurations", [])
        for config in configurations:
            # First, handle the standard nodes structure
            nodes = config.get("nodes", [])
            for node in nodes:
                cpe_matches = node.get("cpeMatch", [])
                for match in cpe_matches:
                    if match.get("vulnerable"):
                        cpe_str = match.get("criteria")
                        if not cpe_str:
                            continue
                        parsed = NVDExtractor.parse_cpe_string(cpe_str)
                        if parsed:
                            parsed["cve_id"] = cve_id
                            cpes.append(parsed)
            # Some CVE entries place cpeMatch directly under the config (no nodes)
            direct_matches = config.get("cpeMatch", [])
            for match in direct_matches:
                if match.get("vulnerable"):
                    cpe_str = match.get("criteria")
                    if not cpe_str:
                        continue
                    parsed = NVDExtractor.parse_cpe_string(cpe_str)
                    if parsed:
                        parsed["cve_id"] = cve_id
                        cpes.append(parsed)
        return cpes

    @staticmethod
    def extract_cpes_from_cve_file(filepath: str) -> list:
        """Read a CVE JSON file and extract all CPE records from all CVEs.
        Returns a list of CPE dicts (one per CPE entry across all CVEs).
        """
        import json

        with open(filepath, "r") as f:
            cve_data = json.load(f)
        all_cpes = []
        for cve_item in cve_data:
            cpes = NVDExtractor.extract_cpes_from_cve(cve_item)
            all_cpes.extend(cpes)
        return all_cpes

    @staticmethod
    def create_venv_if_not_exists():
        if not os.path.exists("venv"):
            print("Creating virtual environment...")
            subprocess.run(
                ["python", "-m", "venv", "venv"], check=True
            )  # Fixed os.system
            print("Installing requirements...")
            subprocess.run(
                ["python", "-m", "pip", "install", "-r", "requirements.txt"], check=True
            )  # Fixed os.system


'''
def display_help():
    print("""
  NVD Data Extractor Help

  Usage: python main.py [options]
  Options:
      --cve-limit=50        Number of CVE entries to extract per page (default: 50)
      --cpe-limit=50        Number of CPE entries to extract per page (default: 50)
      --keywords="str"      Comma-separated keywords for filtering (e.g., "Microsoft,Red Hat")
      --exact-match         Require exact keyword match
      --cpe-criteria="str"  Filter CPE using CPE Match Criteria UUID
      --cve-date="str"      Date range for CVEs (YYYY-MM-DD,YYYY-MM-DD)
      --cpe-date="str"      Date range for CPEs (YYYY-MM-DD,YYYY-MM-DD)
      --help                Show this help message
      --venv-upgrade       Create/update virtual environment
  """)
'''
