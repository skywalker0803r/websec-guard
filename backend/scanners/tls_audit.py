import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

from .base import BaseScanner, fingerprint


class TLSAudit(BaseScanner):
    tool = "tls_audit"

    async def scan(self, url: str, domain: str):
        if urlparse(url).scheme != "https":
            return [{
                "fingerprint": fingerprint(domain, self.tool, "TLS_NOT_HTTPS", url),
                "tool": self.tool, "rule_id": "TLS_NOT_HTTPS", "severity": "medium",
                "possible_host_compromise": False, "title": "Target is not served over HTTPS",
                "location": url, "evidence": "HTTP scheme used",
                "remediation": "Serve the target exclusively over HTTPS.",
            }]
        host = urlparse(url).hostname
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert()
        not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days = (not_after - datetime.now(timezone.utc)).days
        if days < 30:
            return [{
                "fingerprint": fingerprint(domain, self.tool, "CERT_EXPIRING", host),
                "tool": self.tool, "rule_id": "CERT_EXPIRING", "severity": "high" if days < 7 else "medium",
                "possible_host_compromise": False, "title": "TLS certificate expires soon",
                "location": host, "evidence": f"Certificate expires in {days} days",
                "remediation": "Renew and deploy the TLS certificate.",
            }]
        return []
