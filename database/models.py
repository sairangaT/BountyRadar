"""Database models and domain dataclasses for BountyRadar."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Classification(str, Enum):
    """Exact five-tier program classification system."""

    CONFIRMED_SELF_HOSTED_BOUNTY = "Confirmed self-hosted bounty"
    SELF_HOSTED_VDP = "Self-hosted VDP"
    THIRD_PARTY_HOSTED = "Third-party hosted"
    POTENTIAL_NEW_PROGRAM = "Potential new program"
    FALSE_POSITIVE = "False positive"


# Ordering used to detect meaningful upgrades (e.g., VDP -> Confirmed bounty)
CLASSIFICATION_RANK: dict[str, int] = {
    Classification.FALSE_POSITIVE.value: 0,
    Classification.POTENTIAL_NEW_PROGRAM.value: 1,
    Classification.THIRD_PARTY_HOSTED.value: 2,
    Classification.SELF_HOSTED_VDP.value: 3,
    Classification.CONFIRMED_SELF_HOSTED_BOUNTY.value: 4,
}


def utc_now_iso() -> str:
    """Return current UTC timestamp as an ISO-8601 string."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


@dataclass
class DiscoveryCandidate:
    """Raw lead emitted by a discovery source before crawling/verification."""

    url: str
    source: str  # e.g., "github", "rss", "search:brave", "company_pages"
    company_name: str = ""
    domain: str = ""
    title: str = ""
    snippet: str = ""
    announcement_url: str = ""
    source_published_at: str = ""  # Date reported by feed/API (NOT blindly launch date)
    source_date_kind: str = ""  # e.g., "rss_pubdate", "github_created", "search_indexed"
    evidence_urls: list[str] = field(default_factory=list)
    raw_metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class WellKnownFindings:
    """Parsed well-known security/bugbounty text file data."""

    found_urls: list[str] = field(default_factory=list)
    security_txt_url: str = ""
    bugbounty_txt_url: str = ""
    contacts: list[str] = field(default_factory=list)
    policy_urls: list[str] = field(default_factory=list)
    acknowledgments_urls: list[str] = field(default_factory=list)
    canonical_urls: list[str] = field(default_factory=list)
    encryption_urls: list[str] = field(default_factory=list)
    expires: str = ""
    preferred_languages: str = ""
    raw_text_snippets: dict[str, str] = field(default_factory=dict)


@dataclass
class SeverityReward:
    """A single row parsed from a severity/reward table or reward statement."""

    severity: str
    reward: str


@dataclass
class CrawlResult:
    """Structured HTTP fetch + HTML extraction output for a candidate URL."""

    requested_url: str
    final_url: str = ""
    status_code: int = 0
    accessible: bool = False
    blocked_by_robots: bool = False
    error: str = ""
    content_type: str = ""
    title: str = ""
    text: str = ""
    raw_html: str = ""
    outbound_links: list[str] = field(default_factory=list)
    meta_dates: dict[str, str] = field(default_factory=dict)
    redirect_chain: list[str] = field(default_factory=list)
    is_well_known_only: bool = False
    well_known: WellKnownFindings = field(default_factory=WellKnownFindings)


@dataclass
class VerificationResult:
    """Evidence-backed verification checks performed on a crawled program."""

    page_accessible: bool = False
    accepting_reports: bool = False
    rewards_verified: bool = False
    reward_summary: str = ""
    reward_mentions: list[str] = field(default_factory=list)
    severity_table: list[SeverityReward] = field(default_factory=list)
    has_explicit_no_bounty: bool = False
    is_closed_or_paused: bool = False
    third_party_platform: str = ""
    third_party_url: str = ""
    security_contact: str = ""
    scope_items: list[str] = field(default_factory=list)
    company_name: str = ""
    domain: str = ""
    program_url: str = ""
    announcement_url: str = ""
    evidence_launch_date: str = ""
    launch_date_source: str = "unknown"  # official_announcement, meta_published, json_ld, page_text, rss_pubdate, github_api, unknown
    launch_evidence_text: str = ""
    is_genuinely_new: bool = False
    newness_confidence: str = "low"  # high, medium, low
    security_txt_only: bool = False
    evidence_urls: list[str] = field(default_factory=list)
    verification_notes: list[str] = field(default_factory=list)
    content_fingerprint: str = ""


@dataclass
class ProgramRecord:
    """Final persisted BountyRadar program record."""

    dedup_key: str
    domain: str
    company_name: str
    program_url: str
    classification: str
    confidence: str  # high, medium, low
    confidence_score: float  # 0.0 - 1.0
    security_contact: str = ""
    scope_summary: str = ""
    scope_items: list[str] = field(default_factory=list)
    reward_summary: str = ""
    severity_table: list[dict[str, str]] = field(default_factory=list)
    third_party_platform: str = ""
    third_party_url: str = ""
    announcement_url: str = ""
    evidence_launch_date: str = ""
    launch_date_source: str = "unknown"
    launch_evidence_text: str = ""
    is_genuinely_new: bool = False
    newness_confidence: str = "low"
    evidence_urls: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    source: str = ""
    content_fingerprint: str = ""
    first_discovered_at: str = field(default_factory=utc_now_iso)
    last_checked_at: str = field(default_factory=utc_now_iso)
    alerted_at: str = ""
    alerted_classification: str = ""
    id: int | None = None
