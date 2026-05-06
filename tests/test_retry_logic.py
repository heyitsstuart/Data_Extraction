import pytest
import time
import requests
from unittest.mock import Mock, patch
from src.extract.cve_api import fetch_published_cves, fetch_modified_cves
from datetime import datetime

# Test the retry wrapper functionality
def test_retry_on_429_with_exponential_backoff():
    """Test that 429 errors trigger retries with exponential backoff"""
    pass

def test_retry_on_5xx_errors():
    """Test that 5xx errors trigger retries"""
    pass

def test_no_retry_on_non_retryable_4xx():
    """Test that 401, 403 etc. don't trigger retries"""
    pass

def test_respect_retry_after_header():
    """Test that Retry-After header is used when present"""
    pass

def test_max_retries_exceeded():
    """Test that after max retries, exception is raised"""
    pass