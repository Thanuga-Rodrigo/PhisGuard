"""
PhishGuard - Google Safe Browsing API Integration
Checks URLs against Google's threat intelligence database.
"""

import os
import requests
from typing import Dict, List, Optional


class GoogleSafeBrowsingService:
    """Google Safe Browsing Lookup API v4 client."""

    API_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

    THREAT_TYPES = [
        "MALWARE",
        "SOCIAL_ENGINEERING",
        "UNWANTED_SOFTWARE",
        "POTENTIALLY_HARMFUL_APPLICATION"
    ]

    PLATFORM_TYPES = ["ANY_PLATFORM"]
    THREAT_ENTRY_TYPES = ["URL"]

    def __init__(self, api_key=None):
        self.api_key = api_key or os.getenv('GOOGLE_SAFE_BROWSING_API_KEY', '')

    @property
    def is_configured(self):
        """Check if the API key is configured."""
        return bool(self.api_key) and self.api_key != 'your_google_safe_browsing_api_key_here'

    def check_url(self, url: str) -> Dict:
        """
        Check a single URL against Google Safe Browsing.

        Returns:
            dict with keys: url, checked, is_threat, threat_type, platform_type
        """
        if not self.is_configured:
            return {
                'url': url,
                'checked': False,
                'error': 'Google Safe Browsing API key not configured'
            }

        return self._lookup_urls([url])[0] if url else {
            'url': url, 'checked': False, 'error': 'Empty URL'
        }

    def check_urls(self, urls: List[str]) -> List[Dict]:
        """Check multiple URLs against Google Safe Browsing."""
        if not self.is_configured:
            return [{
                'url': url,
                'checked': False,
                'error': 'Google Safe Browsing API key not configured'
            } for url in urls]

        if not urls:
            return []

        return self._lookup_urls(urls)

    def _lookup_urls(self, urls: List[str]) -> List[Dict]:
        """Perform the actual API lookup."""
        try:
            request_body = {
                "client": {
                    "clientId": "phishguard",
                    "clientVersion": "1.0.0"
                },
                "threatInfo": {
                    "threatTypes": self.THREAT_TYPES,
                    "platformTypes": self.PLATFORM_TYPES,
                    "threatEntryTypes": self.THREAT_ENTRY_TYPES,
                    "threatEntries": [{"url": url} for url in urls]
                }
            }

            response = requests.post(
                f"{self.API_URL}?key={self.api_key}",
                json=request_body,
                timeout=10
            )

            if response.status_code == 200:
                data = response.json()
                matches = data.get('matches', [])

                # Build lookup of threats by URL
                threat_map = {}
                for match in matches:
                    matched_url = match['threat']['url']
                    threat_map[matched_url] = {
                        'threat_type': match.get('threatType', 'UNKNOWN'),
                        'platform_type': match.get('platformType', 'UNKNOWN'),
                        'cache_duration': match.get('cacheDuration', '')
                    }

                # Build results for all queried URLs
                results = []
                for url in urls:
                    if url in threat_map:
                        results.append({
                            'url': url,
                            'checked': True,
                            'is_threat': True,
                            'threat_type': threat_map[url]['threat_type'],
                            'platform_type': threat_map[url]['platform_type']
                        })
                    else:
                        results.append({
                            'url': url,
                            'checked': True,
                            'is_threat': False
                        })

                return results

            return [{
                'url': url,
                'checked': False,
                'error': f'API error: {response.status_code}'
            } for url in urls]

        except Exception as e:
            return [{
                'url': url,
                'checked': False,
                'error': str(e)
            } for url in urls]
