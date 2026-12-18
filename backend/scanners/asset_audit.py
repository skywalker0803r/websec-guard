import re

import httpx
from bs4 import BeautifulSoup

from .base import BaseScanner, fingerprint


class AssetAudit(BaseScanner):
    tool = "asset_audit"

    async def scan(self, url: str, domain: str):
        findings = []
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.get(url)
            content = response.content[:2 * 1024 * 1024]
        soup = BeautifulSoup(content, "html.parser")
        text = soup.get_text(" ", strip=True)
        if re.search(r"(AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC )?PRIVATE KEY-----)", text):
            findings.append({
                "fingerprint": fingerprint(domain, self.tool, "PUBLIC_SECRET", url),
                "tool": self.tool, "rule_id": "PUBLIC_SECRET", "severity": "critical",
                "possible_host_compromise": True, "title": "Possible public secret detected",
                "location": url, "evidence": "Secret-like pattern detected; value withheld",
                "remediation": "Remove and rotate exposed credentials.",
            })
        for script in soup.find_all("script", src=True):
            src = script["src"]
            if src.startswith("//") or src.startswith("http"):
                continue
            findings.append({
                "fingerprint": fingerprint(domain, self.tool, "LOCAL_SCRIPT", src),
                "tool": self.tool, "rule_id": "LOCAL_SCRIPT", "severity": "info",
                "possible_host_compromise": False, "title": "Local JavaScript asset",
                "location": src, "evidence": "Public script asset discovered",
                "remediation": "Keep third-party components patched and inventory them.",
            })
        return findings
