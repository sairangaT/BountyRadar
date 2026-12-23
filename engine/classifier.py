"""Rule-based program classifier producing the five required BountyRadar classifications."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from database.models import Classification, CrawlResult, DiscoveryCandidate, VerificationResult
from engine.normalizer import SHARED_CODE_AND_CONTENT_HOSTS, extract_domain


@dataclass
class ClassificationDecision:
    """Output of Classifier.classify()."""

    classification: str
    confidence: str  # high, medium, low
    confidence_score: float  # 0.0 - 1.0
    reasons: list[str]


class Classifier:
    """Deterministic Python rule classifier (no paid AI APIs required)."""

    def __init__(self, keywords: dict[str, Any]) -> None:
        self.keywords = keywords
        self.rules = keywords.get("classification_rules", {})
        self.denylist_hosts = {h.lower() for h in self.rules.get("false_positive_host_denylist", [])}
        self.fp_title_signals = [s.lower() for s in self.rules.get("false_positive_title_signals", [])]
        self.fp_content_signals = [s.lower() for s in self.rules.get("false_positive_content_signals", [])]
        self.vdp_signals = [s.lower() for s in self.rules.get("vdp_signals", [])]
        self.bounty_strong_signals = [s.lower() for s in self.rules.get("bounty_strong_signals", [])]

    def classify(
        self,
        candidate: DiscoveryCandidate,
        crawl: CrawlResult,
        verification: VerificationResult,
    ) -> ClassificationDecision:
        reasons: list[str] = list(verification.verification_notes)
        title_lower = f"{crawl.title} {candidate.title}".lower()
        text_lower = (crawl.text or "").lower()
        domain = verification.domain or extract_domain(crawl.final_url or candidate.url)

        # 1. Host denylist or clear non-program content (listicles, writeups, courses, jobs)
        if domain in self.denylist_hosts:
            reasons.append(f"Host '{domain}' is in false-positive denylist.")
            return ClassificationDecision(
                classification=Classification.FALSE_POSITIVE.value,
                confidence="high",
                confidence_score=0.95,
                reasons=reasons,
            )

        # Shared code/blog hosts (e.g., github.com/user/tool) are not self-hosted company
        # domains unless they point to an external company policy URL.
        if domain in SHARED_CODE_AND_CONTENT_HOSTS and not verification.third_party_platform:
            reasons.append(
                f"Page is hosted on shared code/content platform '{domain}' without a verified external company program URL."
            )
            return ClassificationDecision(
                classification=Classification.FALSE_POSITIVE.value,
                confidence="medium",
                confidence_score=0.8,
                reasons=reasons,
            )

        matched_fp_title = next((sig for sig in self.fp_title_signals if sig in title_lower), "")
        if matched_fp_title:
            reasons.append(f"Title matches false-positive signal: '{matched_fp_title}'.")
            return ClassificationDecision(
                classification=Classification.FALSE_POSITIVE.value,
                confidence="high",
                confidence_score=0.9,
                reasons=reasons,
            )

        matched_fp_content = next((sig for sig in self.fp_content_signals if sig in text_lower), "")
        if matched_fp_content:
            reasons.append(f"Page content matches directory/aggregator false-positive signal: '{matched_fp_content}'.")
            return ClassificationDecision(
                classification=Classification.FALSE_POSITIVE.value,
                confidence="high",
                confidence_score=0.88,
                reasons=reasons,
            )

        # 2. Third-party hosted bounty platforms must be separated from self-hosted programs
        if verification.third_party_platform:
            reasons.append(f"Hosted on or delegates submissions to third-party platform '{verification.third_party_platform}'.")
            return ClassificationDecision(
                classification=Classification.THIRD_PARTY_HOSTED.value,
                confidence="high",
                confidence_score=0.92,
                reasons=reasons,
            )

        # 3. Closed/paused programs
        if verification.is_closed_or_paused:
            reasons.append("Program is marked closed, paused, or deprecated.")
            return ClassificationDecision(
                classification=Classification.FALSE_POSITIVE.value,
                confidence="medium",
                confidence_score=0.75,
                reasons=reasons,
            )

        # 4. Inaccessible pages cannot be confirmed — keep as Potential only if lead looks strong
        if not verification.page_accessible:
            has_lead_signal = any(sig in f"{title_lower} {candidate.snippet.lower()}" for sig in self.bounty_strong_signals)
            if has_lead_signal and not crawl.blocked_by_robots:
                reasons.append("Candidate snippet mentions a bounty, but page could not be verified.")
                return ClassificationDecision(
                    classification=Classification.POTENTIAL_NEW_PROGRAM.value,
                    confidence="low",
                    confidence_score=0.35,
                    reasons=reasons,
                )
            reasons.append("Page is inaccessible and lacks sufficient verified program signals.")
            return ClassificationDecision(
                classification=Classification.FALSE_POSITIVE.value,
                confidence="medium",
                confidence_score=0.65,
                reasons=reasons,
            )

        has_vdp_signal = any(sig in text_lower for sig in self.vdp_signals)
        has_bounty_signal = any(sig in text_lower for sig in self.bounty_strong_signals)

        # 5. security.txt alone is NEVER proof of a paid bug bounty
        if verification.security_txt_only:
            if verification.security_contact or has_vdp_signal:
                reasons.append("Standalone security.txt detected without verified bounty policy page -> Self-hosted VDP.")
                return ClassificationDecision(
                    classification=Classification.SELF_HOSTED_VDP.value,
                    confidence="medium",
                    confidence_score=0.6,
                    reasons=reasons,
                )
            reasons.append("security.txt lacks contact/policy details.")
            return ClassificationDecision(
                classification=Classification.POTENTIAL_NEW_PROGRAM.value,
                confidence="low",
                confidence_score=0.3,
                reasons=reasons,
            )

        # 6. Confirmed self-hosted bounty (strict requirements!)
        if verification.rewards_verified and verification.accepting_reports:
            score = 0.78
            if verification.severity_table:
                score += 0.1
            if verification.scope_items:
                score += 0.05
            if verification.evidence_launch_date and verification.launch_date_source in ("page_text", "json_ld"):
                score += 0.05
            score = min(score, 0.99)
            conf = "high" if score >= 0.85 else "medium"
            reasons.append("Self-hosted program verified with concrete monetary rewards and active reporting path.")
            return ClassificationDecision(
                classification=Classification.CONFIRMED_SELF_HOSTED_BOUNTY.value,
                confidence=conf,
                confidence_score=round(score, 2),
                reasons=reasons,
            )

        # 7. Self-hosted VDP (disclosure policy exists, rewards unconfirmed or explicitly unpaid)
        if (has_vdp_signal or verification.has_explicit_no_bounty) and verification.accepting_reports:
            reasons.append("Self-hosted vulnerability disclosure policy accepting reports; paid rewards not verified.")
            conf = "high" if verification.has_explicit_no_bounty or verification.security_contact else "medium"
            score = 0.8 if conf == "high" else 0.65
            return ClassificationDecision(
                classification=Classification.SELF_HOSTED_VDP.value,
                confidence=conf,
                confidence_score=score,
                reasons=reasons,
            )

        # 8. Potential new program (mentions bounty/rewards or has policy hints, needs manual check)
        if has_bounty_signal or verification.rewards_verified or verification.reward_mentions:
            reasons.append("Bounty/reward signals found, but reporting status or reward proof is incomplete.")
            return ClassificationDecision(
                classification=Classification.POTENTIAL_NEW_PROGRAM.value,
                confidence="medium" if verification.reward_mentions else "low",
                confidence_score=0.5 if verification.reward_mentions else 0.4,
                reasons=reasons,
            )

        # 9. Otherwise not a valid bug bounty / VDP program
        reasons.append("No valid bug bounty or vulnerability disclosure policy evidence detected.")
        return ClassificationDecision(
            classification=Classification.FALSE_POSITIVE.value,
            confidence="medium",
            confidence_score=0.75,
            reasons=reasons,
        )
