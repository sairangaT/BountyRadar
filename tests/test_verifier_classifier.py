"""Unit tests for verification and 5-tier classification rules."""

from __future__ import annotations

import unittest
from datetime import date
from pathlib import Path

from database.models import Classification, CrawlResult, DiscoveryCandidate, WellKnownFindings
from engine.classifier import Classifier
from engine.verifier import Verifier
from main import load_yaml

CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"


class TestVerifierAndClassifier(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.keywords = load_yaml(CONFIG_DIR / "keywords.yaml")
        cls.verifier = Verifier(cls.keywords, freshness_window_days=90)
        cls.classifier = Classifier(cls.keywords)
        cls.today = date(2026, 12, 22)

    def test_confirmed_self_hosted_bounty_with_table_and_launch_date(self) -> None:
        html = """
        <html>
          <head>
            <title>Acme Cloud | Bug Bounty Program</title>
            <meta property="article:published_time" content="2026-12-01T10:00:00Z" />
          </head>
          <body>
            <h1>We launched our bug bounty program on December 1, 2026</h1>
            <p>We are now accepting reports from security researchers. Send reports to security@acmecloud.io.</p>
            <p>In scope: *.acmecloud.io, api.acmecloud.io</p>
            <p>We offer cash rewards for valid vulnerabilities.</p>
            <table>
              <tr><th>Severity</th><th>Reward</th></tr>
              <tr><td>Critical</td><td>$5,000 - $15,000</td></tr>
              <tr><td>High</td><td>$2,000 - $5,000</td></tr>
              <tr><td>Medium</td><td>$500 - $1,500</td></tr>
            </table>
          </body>
        </html>
        """
        cand = DiscoveryCandidate(url="https://acmecloud.io/bug-bounty", source="rss:test")
        crawl = CrawlResult(
            requested_url="https://acmecloud.io/bug-bounty",
            final_url="https://acmecloud.io/bug-bounty",
            status_code=200,
            accessible=True,
            title="Acme Cloud | Bug Bounty Program",
            text=(
                "We launched our bug bounty program on December 1, 2026. "
                "We are now accepting reports from security researchers. Send reports to security@acmecloud.io. "
                "In scope: *.acmecloud.io, api.acmecloud.io. "
                "We offer cash rewards for valid vulnerabilities. "
                "Critical $5,000 - $15,000 High $2,000 - $5,000 Medium $500 - $1,500"
            ),
            raw_html=html,
            meta_dates={"meta_published": "2026-12-01"},
        )

        ver = self.verifier.verify(cand, crawl, today=self.today)
        dec = self.classifier.classify(cand, crawl, ver)

        self.assertEqual(dec.classification, Classification.CONFIRMED_SELF_HOSTED_BOUNTY.value)
        self.assertEqual(dec.confidence, "high")
        self.assertTrue(ver.rewards_verified)
        self.assertTrue(ver.is_genuinely_new)
        self.assertEqual(ver.evidence_launch_date, "2026-12-01")
        self.assertEqual(ver.launch_date_source, "page_text")
        self.assertEqual(ver.security_contact, "security@acmecloud.io")
        self.assertIn("*.acmecloud.io", ver.scope_items)
        self.assertEqual(len(ver.severity_table), 3)

    def test_security_txt_alone_is_never_confirmed_paid_bounty(self) -> None:
        cand = DiscoveryCandidate(url="https://example.com/.well-known/security.txt", source="company_pages")
        crawl = CrawlResult(
            requested_url="https://example.com/.well-known/security.txt",
            final_url="https://example.com/.well-known/security.txt",
            status_code=200,
            accessible=True,
            is_well_known_only=True,
            text="Contact: mailto:security@example.com\nPreferred-Languages: en\nWe pay bug bounty rewards up to $10,000.",
            well_known=WellKnownFindings(
                found_urls=["https://example.com/.well-known/security.txt"],
                security_txt_url="https://example.com/.well-known/security.txt",
                contacts=["mailto:security@example.com"],
            ),
        )

        ver = self.verifier.verify(cand, crawl, today=self.today)
        dec = self.classifier.classify(cand, crawl, ver)

        self.assertTrue(ver.security_txt_only)
        self.assertFalse(ver.rewards_verified)
        self.assertNotEqual(dec.classification, Classification.CONFIRMED_SELF_HOSTED_BOUNTY.value)
        self.assertEqual(dec.classification, Classification.SELF_HOSTED_VDP.value)

    def test_self_hosted_vdp_without_monetary_rewards(self) -> None:
        cand = DiscoveryCandidate(url="https://safeorg.org/security", source="rss:test")
        crawl = CrawlResult(
            requested_url="https://safeorg.org/security",
            final_url="https://safeorg.org/security",
            status_code=200,
            accessible=True,
            title="Vulnerability Disclosure Policy - SafeOrg",
            text=(
                "SafeOrg maintains a coordinated vulnerability disclosure policy. "
                "Please submit a report to security@safeorg.org. "
                "At this time we do not offer monetary rewards or cash bounties."
            ),
        )

        ver = self.verifier.verify(cand, crawl, today=self.today)
        dec = self.classifier.classify(cand, crawl, ver)

        self.assertEqual(dec.classification, Classification.SELF_HOSTED_VDP.value)
        self.assertTrue(ver.has_explicit_no_bounty)
        self.assertFalse(ver.rewards_verified)

    def test_third_party_hosted_detection(self) -> None:
        cand = DiscoveryCandidate(url="https://widget.io/security", source="search:brave")
        crawl = CrawlResult(
            requested_url="https://widget.io/security",
            final_url="https://widget.io/security",
            status_code=200,
            accessible=True,
            title="Widget Security",
            text="Our bug bounty program is hosted on HackerOne. Submit your report on HackerOne for cash rewards up to $10,000.",
            outbound_links=["https://hackerone.com/widget"],
        )

        ver = self.verifier.verify(cand, crawl, today=self.today)
        dec = self.classifier.classify(cand, crawl, ver)

        self.assertEqual(dec.classification, Classification.THIRD_PARTY_HOSTED.value)
        self.assertEqual(ver.third_party_platform, "hackerone")
        self.assertEqual(ver.third_party_url, "https://hackerone.com/widget")

    def test_search_indexing_date_is_not_treated_as_launch_date(self) -> None:
        cand = DiscoveryCandidate(
            url="https://oldco.com/bug-bounty",
            source="search:brave",
            source_published_at="2026-12-20",
            source_date_kind="search_indexed",
        )
        crawl = CrawlResult(
            requested_url="https://oldco.com/bug-bounty",
            final_url="https://oldco.com/bug-bounty",
            status_code=200,
            accessible=True,
            title="OldCo Bug Bounty",
            text="OldCo bug bounty rewards up to $5,000 USD. Submit a report to security@oldco.com.",
        )

        ver = self.verifier.verify(cand, crawl, today=self.today)

        self.assertEqual(ver.evidence_launch_date, "")
        self.assertEqual(ver.launch_date_source, "unknown")
        self.assertFalse(ver.is_genuinely_new)
        self.assertIn("indexing date", ver.launch_evidence_text.lower())

    def test_old_launch_date_is_flagged_not_genuinely_new(self) -> None:
        cand = DiscoveryCandidate(url="https://legacy.io/bounty", source="rss:test")
        crawl = CrawlResult(
            requested_url="https://legacy.io/bounty",
            final_url="https://legacy.io/bounty",
            status_code=200,
            accessible=True,
            title="Legacy Bug Bounty",
            text="We launched our bug bounty program on January 10, 2022. Rewards up to $2,500. Contact security@legacy.io.",
        )

        ver = self.verifier.verify(cand, crawl, today=self.today)

        self.assertEqual(ver.evidence_launch_date, "2022-01-10")
        self.assertFalse(ver.is_genuinely_new)

    def test_false_positive_for_listicle_and_closed_program(self) -> None:
        listicle_cand = DiscoveryCandidate(url="https://blog.example.org/top-10", source="search:brave")
        listicle_crawl = CrawlResult(
            requested_url="https://blog.example.org/top-10",
            final_url="https://blog.example.org/top-10",
            status_code=200,
            accessible=True,
            title="Top 10 Bug Bounty Programs in 2026",
            text="Here is a list of bug bounty rewards up to $100,000.",
        )
        ver1 = self.verifier.verify(listicle_cand, listicle_crawl, today=self.today)
        self.assertEqual(
            self.classifier.classify(listicle_cand, listicle_crawl, ver1).classification,
            Classification.FALSE_POSITIVE.value,
        )

        closed_cand = DiscoveryCandidate(url="https://closed.io/security", source="rss:test")
        closed_crawl = CrawlResult(
            requested_url="https://closed.io/security",
            final_url="https://closed.io/security",
            status_code=200,
            accessible=True,
            title="Closed Security Program",
            text="Our bug bounty program is closed and no longer accepting reports.",
        )
        ver2 = self.verifier.verify(closed_cand, closed_crawl, today=self.today)
        self.assertEqual(
            self.classifier.classify(closed_cand, closed_crawl, ver2).classification,
            Classification.FALSE_POSITIVE.value,
        )

    def test_potential_new_program_when_reward_unverified(self) -> None:
        cand = DiscoveryCandidate(url="https://startup.dev/bounty", source="rss:test")
        crawl = CrawlResult(
            requested_url="https://startup.dev/bounty",
            final_url="https://startup.dev/bounty",
            status_code=200,
            accessible=True,
            title="Startup Bug Bounty",
            text="Stay tuned! We are launching our bug bounty rewards page next month with cash rewards.",
        )
        ver = self.verifier.verify(cand, crawl, today=self.today)
        dec = self.classifier.classify(cand, crawl, ver)
        self.assertEqual(dec.classification, Classification.POTENTIAL_NEW_PROGRAM.value)

    def test_shared_code_host_repo_is_not_confirmed_self_hosted_bounty(self) -> None:
        cand = DiscoveryCandidate(url="https://github.com/someone/direct-bounty-finder", source="github:repos")
        crawl = CrawlResult(
            requested_url="https://github.com/someone/direct-bounty-finder",
            final_url="https://github.com/someone/direct-bounty-finder",
            status_code=200,
            accessible=True,
            title="someone/direct-bounty-finder",
            text="Tool to find bug bounty rewards up to $50 and $0 false positives. Contact security@example.com.",
        )
        ver = self.verifier.verify(cand, crawl, today=self.today)
        dec = self.classifier.classify(cand, crawl, ver)
        self.assertEqual(dec.classification, Classification.FALSE_POSITIVE.value)

    def test_bounty_aggregator_directory_is_false_positive(self) -> None:
        cand = DiscoveryCandidate(url="https://radar.example.dev/", source="github:repos")
        crawl = CrawlResult(
            requested_url="https://radar.example.dev/",
            final_url="https://radar.example.dev/",
            status_code=200,
            accessible=True,
            title="Keiko Bug Bounty Radar",
            text="Browse bug bounty programs and rewards up to $50,000 in our bug bounty directory. Contact security@radar.example.dev.",
        )
        ver = self.verifier.verify(cand, crawl, today=self.today)
        dec = self.classifier.classify(cand, crawl, ver)
        self.assertEqual(dec.classification, Classification.FALSE_POSITIVE.value)


if __name__ == "__main__":
    unittest.main()
