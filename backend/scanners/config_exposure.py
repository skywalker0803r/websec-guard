import httpx

from .base import BaseScanner, fingerprint


PATHS = {
    "/.env": ("env", "Environment file exposed"),
    "/.git/HEAD": ("ref:", "Git metadata exposed"),
    "/wp-config.php.bak": ("<?php", "WordPress backup exposed"),
    "/backup.sql": ("CREATE TABLE", "Database backup exposed"),
    "/actuator/env": ("propertySources", "Spring environment endpoint exposed"),
    "/debug": ("debug", "Debug endpoint exposed"),
    "/phpinfo.php": ("PHP Version", "PHP debug page exposed"),
}


class ConfigExposure(BaseScanner):
    tool = "config_exposure"

    async def scan(self, url: str, domain: str):
        findings = []
        origin = url.rstrip("/")
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
            for path, (marker, title) in PATHS.items():
                response = await client.get(origin + path)
                if len(response.content) > 2 * 1024 * 1024:
                    continue
                if response.status_code == 200 and marker.lower() in response.text[:2 * 1024 * 1024].lower():
                    rule = f"EXPOSED_{path.strip('/').upper().replace('/', '_')}"
                    findings.append({
                        "fingerprint": fingerprint(domain, self.tool, rule, path),
                        "tool": self.tool, "rule_id": rule, "severity": "critical",
                        "possible_host_compromise": True, "title": title,
                        "location": origin + path,
                        "evidence": f"Accessible 200 response matched a non-sensitive {marker!r} characteristic",
                        "remediation": "Remove the file or endpoint and restrict access; rotate exposed secrets.",
                    })
        return findings
