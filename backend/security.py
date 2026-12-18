import ipaddress
import socket
from urllib.parse import urlparse

import dns.resolver


def normalize_url(url: str) -> str:
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Only http and https URLs are allowed")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing credentials are not allowed")
    port = f":{parsed.port}" if parsed.port and parsed.port not in (80, 443) else ""
    scheme = parsed.scheme.lower()
    if (scheme == "http" and parsed.port == 80) or (scheme == "https" and parsed.port == 443):
        port = ""
    host = parsed.hostname.lower().rstrip(".")
    return f"{scheme}://{host}{port}"


def validate_public_url(url: str) -> str:
    normalized = normalize_url(url)
    hostname = urlparse(normalized).hostname
    if not hostname:
        raise ValueError("URL has no hostname")
    try:
        addresses = socket.getaddrinfo(hostname, None)
    except socket.gaierror as exc:
        raise ValueError("Hostname could not be resolved") from exc
    if not addresses:
        raise ValueError("Hostname resolved to no addresses")
    for address in addresses:
        ip = ipaddress.ip_address(address[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
            raise ValueError(f"Non-public address is not allowed: {ip}")
    return normalized


def verify_dns_txt(domain: str, token: str) -> bool:
    name = f"_websec-verify.{domain}"
    try:
        answers = dns.resolver.resolve(name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.LifetimeTimeout):
        return False
    expected = f'"websec-verify={token}"'
    for answer in answers:
        text = answer.to_text().strip()
        if text in (expected, f"websec-verify={token}", f'"websec-verify={token}"'):
            return True
    return False
