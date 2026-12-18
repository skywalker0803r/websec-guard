import socket

import pytest

from backend.security import normalize_url, validate_public_url


def test_normalize_url():
    assert normalize_url("HTTPS://Example.COM") == "https://example.com"


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://example.com", "gopher://example.com"])
def test_rejects_non_http_schemes(url):
    with pytest.raises(ValueError):
        normalize_url(url)


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.1.1", "::1"])
def test_blocks_non_public_addresses(monkeypatch, ip):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args: [(2, 1, 6, "", (ip, 0))])
    with pytest.raises(ValueError):
        validate_public_url("https://example.test")
