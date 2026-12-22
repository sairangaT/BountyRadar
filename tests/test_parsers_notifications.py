"""Unit tests for RSS parser, security.txt parser, SSRF guard, and Telegram formatting."""

from __future__ import annotations

import json
import unittest

import httpx

from database.models import Classification, ProgramRecord
from discovery.rss import parse_feed_xml
from engine.crawler import looks_like_security_txt, parse_security_txt
from engine.http_client import is_safe_public_url
from notifications.telegram import TelegramNotifier, format_program_alert


class TestParsersAndNotifications(unittest.TestCase):
    def test_rss_and_atom_parsing(self) -> None:
        rss_xml = """<?xml version="1.0"?>
        <rss version="2.0"><channel><title>Feed</title>
          <item>
            <title>Launching our bug bounty program</title>
            <link>https://acme.io/bug-bounty</link>
            <description>Rewards up to $10,000</description>
            <pubDate>Mon, 14 Dec 2026 10:00:00 GMT</pubDate>
          </item>
        </channel></rss>"""
        items = parse_feed_xml(rss_xml)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["link"], "https://acme.io/bug-bounty")

        atom_xml = """<?xml version="1.0" encoding="utf-8"?>
        <feed xmlns="http://www.w3.org/2005/Atom">
          <entry>
            <title>New security.txt policy</title>
            <link rel="alternate" href="https://beta.io/security"/>
            <summary>Disclosure details</summary>
            <updated>2026-12-15T08:00:00Z</updated>
          </entry>
        </feed>"""
        atom_items = parse_feed_xml(atom_xml)
        self.assertEqual(len(atom_items), 1)
        self.assertEqual(atom_items[0]["link"], "https://beta.io/security")

    def test_security_txt_parser_rejects_html_soft_404(self) -> None:
        self.assertFalse(looks_like_security_txt("<!DOCTYPE html><html><body>Not found</body></html>", "text/html"))
        self.assertEqual(parse_security_txt("<html>Contact: bad@example.com</html>")["contacts"], [])

        valid = """
        # Security policy
        Contact: mailto:security@acme.io
        Policy: /security/bug-bounty
        Expires: 2027-06-01T00:00:00.000Z
        Preferred-Languages: en
        """
        self.assertTrue(looks_like_security_txt(valid, "text/plain"))
        parsed = parse_security_txt(valid, source_url="https://acme.io/.well-known/security.txt")
        self.assertEqual(parsed["contacts"], ["mailto:security@acme.io"])
        self.assertEqual(parsed["policy_urls"], ["https://acme.io/security/bug-bounty"])

    def test_ssrf_guard_blocks_private_and_metadata_hosts(self) -> None:
        self.assertFalse(is_safe_public_url("http://127.0.0.1:8080/")[0])
        self.assertFalse(is_safe_public_url("http://169.254.169.254/latest/meta-data/")[0])
        self.assertFalse(is_safe_public_url("http://localhost/security.txt")[0])
        self.assertFalse(is_safe_public_url("http://10.0.0.5/")[0])
        self.assertTrue(is_safe_public_url("https://acme.io/.well-known/security.txt")[0])

    def test_telegram_alert_escapes_html_and_sends_via_mock_transport(self) -> None:
        rec = ProgramRecord(
            dedup_key="self:acme.io",
            domain="acme.io",
            company_name="Acme <Security> & Co",
            program_url="https://acme.io/bug-bounty?a=1&b=2",
            classification=Classification.CONFIRMED_SELF_HOSTED_BOUNTY.value,
            confidence="high",
            confidence_score=0.95,
            reward_summary="$500 - $10,000",
            security_contact="security@acme.io",
            evidence_launch_date="2026-12-15",
            launch_date_source="page_text",
            is_genuinely_new=True,
            evidence_urls=["https://acme.io/bug-bounty"],
            source="rss:hn",
        )
        msg = format_program_alert(rec)
        self.assertIn("Acme &lt;Security&gt; &amp; Co", msg)
        self.assertIn("https://acme.io/bug-bounty?a=1&amp;b=2", msg)

        captured: dict[str, object] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["url"] = str(request.url)
            captured["body"] = json.loads(request.content.decode("utf-8"))
            return httpx.Response(200, json={"ok": True, "result": {"message_id": 1}})

        notifier = TelegramNotifier(
            bot_token="FAKE_TOKEN_FOR_TEST",
            chat_id="123456",
            dry_run=False,
            transport=httpx.MockTransport(handler),
        )
        self.assertTrue(notifier.send_alert(rec))
        self.assertIn("/sendMessage", str(captured["url"]))
        self.assertEqual(captured["body"]["chat_id"], "123456")  # type: ignore[index]


if __name__ == "__main__":
    unittest.main()
