import dns.resolver

from .base import BaseScanner, fingerprint


class DNSAudit(BaseScanner):
    tool = "dns_audit"

    def _has(self, domain: str, record: str):
        try:
            dns.resolver.resolve(domain, record)
            return True
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.LifetimeTimeout):
            return False

    async def scan(self, url: str, domain: str):
        findings = []
        if not self._has(domain, "CAA"):
            findings.append({
                "fingerprint": fingerprint(domain, self.tool, "CAA_MISSING", "CAA"),
                "tool": self.tool, "rule_id": "CAA_MISSING", "severity": "low",
                "possible_host_compromise": False, "title": "CAA record missing",
                "location": domain, "evidence": "No CAA DNS record found",
                "remediation": "Publish an appropriate CAA record.",
            })
        if not self._has(domain, "TXT"):
            findings.append({
                "fingerprint": fingerprint(domain, self.tool, "TXT_MISSING", "TXT"),
                "tool": self.tool, "rule_id": "TXT_MISSING", "severity": "low",
                "possible_host_compromise": False, "title": "No TXT records found",
                "location": domain, "evidence": "No TXT DNS records found",
                "remediation": "Configure SPF, DMARC and other required TXT records.",
            })
        return findings
