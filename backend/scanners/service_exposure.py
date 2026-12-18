import asyncio
import socket

from .base import BaseScanner, fingerprint


PORTS = {
    22: ("SSH", "high"), 3389: ("RDP", "high"), 2375: ("unencrypted Docker API", "critical"),
    3306: ("MySQL", "critical"), 5432: ("PostgreSQL", "critical"), 6379: ("Redis", "critical"),
    27017: ("MongoDB", "critical"), 445: ("SMB", "high"),
}


class ServiceExposure(BaseScanner):
    tool = "service_exposure"

    async def scan(self, url: str, domain: str):
        loop = asyncio.get_running_loop()
        findings = []
        for port, (name, severity) in PORTS.items():
            try:
                result = await loop.run_in_executor(None, lambda p=port: socket.create_connection((domain, p), timeout=1.0))
                result.close()
            except OSError:
                continue
            rule = f"EXPOSED_PORT_{port}"
            findings.append({
                "fingerprint": fingerprint(domain, self.tool, rule, str(port)),
                "tool": self.tool, "rule_id": rule, "severity": severity,
                "possible_host_compromise": True, "title": f"{name} service exposed on port {port}",
                "location": f"{domain}:{port}", "evidence": "TCP connection succeeded",
                "remediation": "Restrict access with firewall rules or VPN and disable unnecessary exposure.",
            })
        return findings
