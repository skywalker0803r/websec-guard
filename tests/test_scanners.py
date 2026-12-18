from backend.scanners.base import fingerprint


def test_fingerprint_consistent():
    first = fingerprint("example.com", "header_audit", "CSP_MISSING", "content-security-policy")
    second = fingerprint("example.com", "header_audit", "CSP_MISSING", "content-security-policy")
    assert first == second
    assert len(first) == 64


def test_fingerprint_changes_by_location():
    first = fingerprint("example.com", "header_audit", "CSP_MISSING", "content-security-policy")
    second = fingerprint("example.com", "header_audit", "CSP_MISSING", "x-frame-options")
    assert first != second
