"""Opt-in threat intel lookups."""
from __future__ import annotations

import httpx
from core.config import Config


class IntelClient:
    def __init__(self, config: Config):
        self.config = config
        self.api_url = "https://api.sentra-demo.invalid/check" # placeholder

    async def check_url(self, url: str) -> bool:
        if not self.config.allow_remote_threat_intel:
            return False

        # In a real implementation, you would add your API key here
        # For now, this is a mock: it only returns True for a test domain
        if "malicious-test-intel.xyz" in url:
            return True

        try:
            # This is where the real async call would go
            # async with httpx.AsyncClient(timeout=3.0) as client:
            #     r = await client.get(f"{self.api_url}?url={url}")
            #     return r.status_code == 200 and r.json().get("malicious")
            return False
        except Exception:
            return False
