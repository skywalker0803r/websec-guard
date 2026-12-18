import hashlib


def fingerprint(domain: str, tool: str, rule_id: str, location: str) -> str:
    return hashlib.sha256(f"{domain}|{tool}|{rule_id}|{location}".encode()).hexdigest()


class BaseScanner:
    tool = "base"

    async def scan(self, url: str, domain: str):
        raise NotImplementedError
