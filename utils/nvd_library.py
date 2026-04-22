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
            "User-Agent": "NVD-Extractor/1.0 (https://example.com; contact@example.com)"
        }
        if self.api_key:
            headers["apiKey"] = self.api_key
        return headers

    def make_request(self, endpoint, params=None):
        try:
            response = requests.get(
                f"{self.base_url}{endpoint}", headers=self.headers, params=params
            )
            if response.status_code == 200:
                return response.json()
            elif response.status_code == 403:
                print("Authentication required. Check your API key in .env file")
            elif response.status_code == 429:
                retry_after = int(response.headers.get("Retry-After", 10))
                print(f"Rate limit hit. Waiting {retry_after} seconds...")
                time.sleep(retry_after)
                return self.make_request(endpoint, params)
            else:
                print(f"Error {response.status_code}: {response.text}")
            return None
        except Exception as e:
            print(f"Request failed: {str(e)}")
            return None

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
