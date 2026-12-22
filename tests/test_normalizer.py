"""Unit tests for URL, domain, date, and fingerprint normalization."""

from __future__ import annotations

import unittest

from engine.normalizer import (
    compute_content_fingerprint,
    extract_domain,
    extract_hostname,
    infer_company_name,
    is_well_known_path,
    normalize_url,
    parse_date_to_iso,
)


class TestNormalizer(unittest.TestCase):
    def test_normalize_url_strips_tracking_and_trailing_slash(self) -> None:
        url = "HTTPS://WWW.Example.com:443/bug-bounty/?utm_source=twitter&b=2&a=1#rewards"
        self.assertEqual(normalize_url(url), "https://www.example.com/bug-bounty?a=1&b=2")

    def test_normalize_url_rejects_non_http_schemes(self) -> None:
        self.assertEqual(normalize_url("javascript:alert(1)"), "")
        self.assertEqual(normalize_url("file:///etc/passwd"), "")
        self.assertEqual(normalize_url("data:text/html,test"), "")
        self.assertEqual(normalize_url("example.com:8080/security"), "https://example.com:8080/security")

    def test_extract_domain_handles_subdomains_and_multipart_tlds(self) -> None:
        self.assertEqual(extract_domain("https://security.acme.com/policy"), "acme.com")
        self.assertEqual(extract_domain("https://www.example.co.uk/security.txt"), "example.co.uk")
        self.assertEqual(extract_domain("https://acme.github.io/security"), "acme.github.io")
        self.assertEqual(extract_domain("https://keiko-radar.pages.dev/"), "keiko-radar.pages.dev")
        self.assertEqual(extract_hostname("https://www.sub.example.com/x"), "sub.example.com")

    def test_is_well_known_path(self) -> None:
        self.assertTrue(is_well_known_path("https://acme.com/.well-known/security.txt"))
        self.assertTrue(is_well_known_path("https://acme.com/security/bug-bounty.txt"))
        self.assertFalse(is_well_known_path("https://acme.com/bug-bounty"))

    def test_parse_date_to_iso(self) -> None:
        self.assertEqual(parse_date_to_iso("2026-11-20T12:34:56Z"), "2026-11-20")
        self.assertEqual(parse_date_to_iso("November 5, 2026"), "2026-11-05")
        self.assertEqual(parse_date_to_iso("5 Nov 2026"), "2026-11-05")
        self.assertEqual(parse_date_to_iso("Mon, 16 Nov 2026 09:00:00 GMT"), "2026-11-16")
        self.assertEqual(parse_date_to_iso("not a date"), "")

    def test_infer_company_name(self) -> None:
        self.assertEqual(infer_company_name("acme-corp.io", "Bug Bounty Program | Acme Corp"), "Acme Corp")
        self.assertEqual(infer_company_name("acme-corp.io", ""), "Acme Corp")

    def test_fingerprint_is_deterministic(self) -> None:
        fp1 = compute_content_fingerprint("https://www.acme.com", "Rewards  up to  $10,000", "$10,000")
        fp2 = compute_content_fingerprint("acme.com", "rewards up to $10,000", "$10,000")
        self.assertEqual(fp1, fp2)


if __name__ == "__main__":
    unittest.main()
