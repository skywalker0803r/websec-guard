import httpx

from .base import BaseScanner, fingerprint


class CVECorrelator(BaseScanner):
    tool = "cve_correlator"

    async def scan(self, url: str, domain: str, components=None):
        findings = []
        components = components or []
        async with httpx.AsyncClient(timeout=10.0) as client:
            for component in components:
                ecosystem = component.get("ecosystem")
                name = component.get("name")
                version = component.get("version")
                if not (ecosystem and name and version):
                    continue
                response = await client.post(
                    "https://api.osv.dev/v1/query",
                    json={"version": version, "package": {"name": name, "ecosystem": ecosystem}},
                )
                if response.status_code != 200:
                    continue
                for vuln in response.json().get("vulns", [])[:20]:
                    finding_id = vuln.get("id", "UNKNOWN")
                    findings.append({
                        "fingerprint": fingerprint(domain, self.tool, finding_id, f"{name}:{version}"),
                        "tool": self.tool, "rule_id": finding_id, "severity": "high",
                        "possible_host_compromise": True,
                        "title": f"Known vulnerability affects {name} {version}",
                        "location": name, "evidence": vuln.get("summary", "OSV vulnerability match"),
                        "remediation": "Upgrade the affected component and verify the vendor advisory.",
                    })
        return findings
