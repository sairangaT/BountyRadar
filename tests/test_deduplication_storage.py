"""Unit tests for SQLite persistence and deduplication logic."""

from __future__ import annotations

import unittest

from database.models import Classification, ProgramRecord
from database.storage import Storage
from engine.deduplication import Deduplicator, build_dedup_key
from main import should_send_alert


class TestDeduplicationAndStorage(unittest.TestCase):
    def setUp(self) -> None:
        self.storage = Storage(":memory:")
        self.deduper = Deduplicator(self.storage)

    def tearDown(self) -> None:
        self.storage.close()

    def test_dedup_key_groups_self_hosted_by_root_domain(self) -> None:
        k1 = build_dedup_key("acme.com", "https://acme.com/.well-known/security.txt")
        k2 = build_dedup_key("security.acme.com", "https://security.acme.com/bug-bounty")
        self.assertEqual(k1, k2)

    def test_dedup_key_separates_third_party_programs_on_same_platform(self) -> None:
        k1 = build_dedup_key("hackerone.com", "https://hackerone.com/alpha", "hackerone")
        k2 = build_dedup_key("hackerone.com", "https://hackerone.com/beta", "hackerone")
        self.assertNotEqual(k1, k2)

    def test_insert_duplicate_and_upgrade_flow(self) -> None:
        vdp = ProgramRecord(
            dedup_key=build_dedup_key("acme.io", "https://acme.io/security"),
            domain="acme.io",
            company_name="Acme",
            program_url="https://acme.io/security",
            classification=Classification.SELF_HOSTED_VDP.value,
            confidence="medium",
            confidence_score=0.65,
            evidence_urls=["https://acme.io/security"],
            content_fingerprint="fp-vdp",
            source="company_pages",
        )
        d1 = self.deduper.check(vdp)
        self.assertFalse(d1.is_duplicate)
        self.storage.insert(vdp)

        # Re-seeing same domain as VDP is a duplicate
        d2 = self.deduper.check(vdp)
        self.assertTrue(d2.is_duplicate)
        self.assertFalse(d2.is_upgrade)

        # Later discovering a paid bounty policy on same domain upgrades the record!
        bounty = ProgramRecord(
            dedup_key=build_dedup_key("security.acme.io", "https://security.acme.io/bug-bounty"),
            domain="acme.io",
            company_name="Acme",
            program_url="https://security.acme.io/bug-bounty",
            classification=Classification.CONFIRMED_SELF_HOSTED_BOUNTY.value,
            confidence="high",
            confidence_score=0.92,
            reward_summary="Critical: $5,000",
            evidence_launch_date="2026-12-10",
            launch_date_source="page_text",
            is_genuinely_new=True,
            evidence_urls=["https://security.acme.io/bug-bounty"],
            content_fingerprint="fp-bounty",
            source="rss:hn",
        )
        d3 = self.deduper.check(bounty)
        self.assertTrue(d3.is_duplicate)
        self.assertTrue(d3.is_upgrade)
        assert d3.existing is not None
        self.storage.update_existing(d3.existing, bounty)

        updated = self.storage.get_by_dedup_key(vdp.dedup_key)
        assert updated is not None
        self.assertEqual(updated.classification, Classification.CONFIRMED_SELF_HOSTED_BOUNTY.value)
        self.assertEqual(updated.reward_summary, "Critical: $5,000")
        self.assertEqual(len(updated.evidence_urls), 2)

        # Alert gate triggers on upgrade when launch evidence is recent
        self.assertTrue(
            should_send_alert(
                bounty,
                is_new_record=False,
                is_upgrade=True,
                existing_alerted_class="",
                alert_classifications={Classification.CONFIRMED_SELF_HOSTED_BOUNTY.value},
                alert_on_upgrade=True,
                alert_on_unknown_launch_date=False,
            )
        )

    def test_duplicate_detected_by_fingerprint_across_domains(self) -> None:
        r1 = ProgramRecord(
            dedup_key="self:acme.com",
            domain="acme.com",
            company_name="Acme",
            program_url="https://acme.com/security",
            classification=Classification.CONFIRMED_SELF_HOSTED_BOUNTY.value,
            confidence="high",
            confidence_score=0.9,
            content_fingerprint="shared-policy-hash",
        )
        self.storage.insert(r1)

        mirror = ProgramRecord(
            dedup_key="self:acme-mirror.com",
            domain="acme-mirror.com",
            company_name="Acme",
            program_url="https://acme-mirror.com/security",
            classification=Classification.CONFIRMED_SELF_HOSTED_BOUNTY.value,
            confidence="high",
            confidence_score=0.9,
            content_fingerprint="shared-policy-hash",
        )
        decision = self.deduper.check(mirror)
        self.assertTrue(decision.is_duplicate)
        self.assertFalse(decision.is_upgrade)

    def test_alert_gate_for_unknown_vs_old_launch_dates(self) -> None:
        unknown_date_bounty = ProgramRecord(
            dedup_key="self:freshco.io",
            domain="freshco.io",
            company_name="FreshCo",
            program_url="https://freshco.io/security",
            classification=Classification.CONFIRMED_SELF_HOSTED_BOUNTY.value,
            confidence="high",
            confidence_score=0.9,
            evidence_launch_date="",
            launch_date_source="unknown",
            is_genuinely_new=False,
        )
        self.assertTrue(
            should_send_alert(
                unknown_date_bounty,
                is_new_record=True,
                is_upgrade=False,
                existing_alerted_class="",
                alert_classifications={Classification.CONFIRMED_SELF_HOSTED_BOUNTY.value},
                alert_on_upgrade=True,
                alert_on_unknown_launch_date=True,
            )
        )

        old_date_bounty = ProgramRecord(
            dedup_key="self:oldco.io",
            domain="oldco.io",
            company_name="OldCo",
            program_url="https://oldco.io/security",
            classification=Classification.CONFIRMED_SELF_HOSTED_BOUNTY.value,
            confidence="high",
            confidence_score=0.9,
            evidence_launch_date="2020-01-01",
            launch_date_source="page_text",
            is_genuinely_new=False,
        )
        self.assertFalse(
            should_send_alert(
                old_date_bounty,
                is_new_record=True,
                is_upgrade=False,
                existing_alerted_class="",
                alert_classifications={Classification.CONFIRMED_SELF_HOSTED_BOUNTY.value},
                alert_on_upgrade=True,
                alert_on_unknown_launch_date=True,
            )
        )


if __name__ == "__main__":
    unittest.main()
