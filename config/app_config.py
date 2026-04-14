import os
from dotenv import load_dotenv


class AppConfig:
    def __init__(self):
        load_dotenv()
        self.NVD_API_KEY = os.getenv("NVD_API_KEY", "NVD_KEY_REQUIRED")
        self.OUTPUT_DIR = os.getenv("OUTPUT_DIR", "data")
        self.request_delay = int(os.getenv("REQUEST_DELAY", "6"))

    @property
    def headers(self):
        headers = {
            "User-Agent": "NVD-Extractor/1.0 (https://example.com; contact@example.com)"
        }
        if self.NVD_API_KEY:
            headers["apiKey"] = self.NVD_API_KEY
        return headers
