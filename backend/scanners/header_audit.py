import httpx

from .base import BaseScanner, fingerprint


class HeaderAudit(BaseScanner):
    tool = "header_audit"

    async def scan(self, url: str, domain: str):
        findings = []
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
            response = await client.get(url)
            if len(response.content) > 2 * 1024 * 1024:
                raise ValueError("Response exceeds 2MB limit")
        headers = {k.lower(): v for k, v in response.headers.items()}

        required = {
            "content-security-policy": ("CSP_MISSING", "Missing Content-Security-Policy"),
            "strict-transport-security": ("HSTS_MISSING", "Missing Strict-Transport-Security"),
            "x-content-type-options": ("NOSNIFF_MISSING", "Missing X-Content-Type-Options"),
        }
        for header, (rule, title) in required.items():
            if header not in headers:
                findings.append({
                    "fingerprint": fingerprint(domain, self.tool, rule, header),
                    "tool": self.tool, "rule_id": rule, "severity": "medium",
                    "possible_host_compromise": False, "title": title,
                    "location": url, "evidence": f"{header} header is absent",
                    "remediation": f"Configure {header} on HTTPS responses.",
                })
        if "set-cookie" in headers and "samesite" not in headers["set-cookie"].lower():
            findings.append({
                "fingerprint": fingerprint(domain, self.tool, "COOKIE_SAMESITE", "set-cookie"),
                "tool": self.tool, "rule_id": "COOKIE_SAMESITE", "severity": "medium",
                "possible_host_compromise": False, "title": "Cookie missing SameSite attribute",
                "location": url, "evidence": "A Set-Cookie value lacks SameSite",
                "remediation": "Set an appropriate SameSite attribute on cookies.",
            })
        return findings
