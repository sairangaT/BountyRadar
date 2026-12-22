"""Evidence-based verifier for bug bounty policy pages, rewards, scope, and launch dates."""

from __future__ import annotations

import re
from datetime import date, datetime, timezone
from typing import Any

from bs4 import BeautifulSoup

from database.models import CrawlResult, DiscoveryCandidate, SeverityReward, VerificationResult
from engine.normalizer import (
    DATE_PATTERNS,
    compute_content_fingerprint,
    dedupe_urls,
    extract_domain,
    extract_hostname,
    infer_company_name,
    is_well_known_path,
    normalize_whitespace,
    parse_date_to_iso,
)

# Currency amounts/ranges in real reward statements (e.g., "$500 - $5,000", "up to $50,000", "EUR 2,500", "5,000 USD")
MONEY_PATTERN = re.compile(
    r"(?:(?:up\s+to\s+|from\s+|starting\s+at\s+)?"
    r"(?:US\$|CA\$|AU\$|\$|€|£|USD\s*|EUR\s*|GBP\s*|INR\s*|₹)"
    r"\s?\d[\d,]*(?:\.\d{1,2})?(?:\s?[kKmM])?"
    r"(?:\s?(?:-|–|—|to)\s?(?:US\$|\$|€|£|USD\s*|EUR\s*|GBP\s*|INR\s*|₹)?\s?\d[\d,]*(?:\.\d{1,2})?(?:\s?[kKmM])?)?)"
    r"|(?:\d[\d,]*(?:\.\d{1,2})?(?:\s?[kKmM])?\s?(?:USD|EUR|GBP|INR)(?:\s?(?:-|–|—|to)\s?\d[\d,]*(?:\s?[kKmM])?\s?(?:USD|EUR|GBP|INR)?)?)",
    re.IGNORECASE,
)

SEVERITY_LABELS = re.compile(r"\b(critical|high|medium|moderate|low|informational|p1|p2|p3|p4)\b", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
SCOPE_DOMAIN_RE = re.compile(r"(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]+)+", re.IGNORECASE)
REWARD_CONTEXT_RE = re.compile(
    r"\b(bounty|bounties|reward|rewards|payout|payouts|award|pay|paid|critical|high|medium|low|severity|p1|p2|p3|p4)\b",
    re.IGNORECASE,
)
LAUNCH_CONTEXT_RE = re.compile(
    r"(?:we\s+launched|launching|introducing|now\s+live|announced|effective\s+(?:date)?|"
    r"published\s+(?:on)?|new\s+bug\s+bounty|bounty\s+program\s+(?:launched|began|started)|started\s+on)",
    re.IGNORECASE,
)

NON_SCOPE_EXTENSIONS = (".png", ".jpg", ".jpeg", ".svg", ".gif", ".css", ".js", ".pdf", ".txt", ".json", ".xml")


def detect_third_party_platform(
    urls: list[str],
    platform_map: dict[str, list[str]],
) -> tuple[str, str]:
    """Check URLs (final URL, redirects, outbound links, iframes, policy URLs) for bounty platforms."""
    for raw_url in urls:
        host = extract_hostname(raw_url)
        if not host:
            continue
        for platform_name, domains in platform_map.items():
            for plat_domain in domains:
                plat = plat_domain.lower().strip()
                if host == plat or host.endswith(f".{plat}"):
                    return platform_name, raw_url
    return "", ""


def extract_reward_evidence(text: str, raw_html: str = "") -> tuple[list[SeverityReward], list[str], str]:
    """Extract grounded reward mentions and severity tables without inventing figures."""
    severity_table: list[SeverityReward] = []
    seen_rows: set[tuple[str, str]] = set()

    if raw_html:
        soup = BeautifulSoup(raw_html, "html.parser")
        for table in soup.find_all("table"):
            table_text = normalize_whitespace(table.get_text(" "))
            if not REWARD_CONTEXT_RE.search(table_text) or not MONEY_PATTERN.search(table_text):
                continue
            for tr in table.find_all("tr"):
                cells = [normalize_whitespace(c.get_text(" ")) for c in tr.find_all(["th", "td"])]
                if len(cells) < 2:
                    continue
                row_text = " | ".join(cells)
                sev_match = SEVERITY_LABELS.search(cells[0]) or SEVERITY_LABELS.search(row_text)
                money_match = MONEY_PATTERN.search(row_text)
                if sev_match and money_match:
                    sev = sev_match.group(1).title()
                    amt = normalize_whitespace(money_match.group(0))
                    key = (sev.lower(), amt.lower())
                    if key not in seen_rows:
                        seen_rows.add(key)
                        severity_table.append(SeverityReward(severity=sev, reward=amt))

    # Sentence/window-level reward mentions (must appear near a bounty/reward/severity word)
    mentions: list[str] = []
    seen_mentions: set[str] = set()
    for match in MONEY_PATTERN.finditer(text or ""):
        start = max(0, match.start() - 70)
        end = min(len(text), match.end() + 70)
        window = normalize_whitespace(text[start:end])
        # Guard against random years like "2026" or unrelated prices (e.g., "plan costs $29/mo")
        if not REWARD_CONTEXT_RE.search(window):
            continue
        amt = normalize_whitespace(match.group(0))
        key = amt.lower()
        if key not in seen_mentions:
            seen_mentions.add(key)
            mentions.append(amt)
        if len(mentions) >= 12:
            break

    # If no HTML table was found, try extracting inline "Critical: $5,000" pairs
    if not severity_table and text:
        inline_pair = re.compile(
            r"\b(critical|high|medium|moderate|low|p1|p2|p3|p4)\s*[:\-–—]\s*"
            r"((?:US\$|\$|€|£|USD\s*|EUR\s*|GBP\s*)\s?\d[\d,]*(?:\s?(?:-|–|—|to)\s?(?:US\$|\$|€|£|USD\s*|EUR\s*|GBP\s*)?\s?\d[\d,]*)?)",
            re.IGNORECASE,
        )
        for m in inline_pair.finditer(text):
            sev = m.group(1).title()
            amt = normalize_whitespace(m.group(2))
            key = (sev.lower(), amt.lower())
            if key not in seen_rows:
                seen_rows.add(key)
                severity_table.append(SeverityReward(severity=sev, reward=amt))

    summary = ""
    if severity_table:
        summary = "; ".join(f"{r.severity}: {r.reward}" for r in severity_table[:6])
    elif mentions:
        summary = ", ".join(mentions[:5])

    return severity_table, mentions, summary


def extract_scope_items(text: str, domain: str) -> list[str]:
    """Extract plausible in-scope hostnames/wildcards mentioned near scope keywords."""
    if not text or not domain:
        return []
    scope_section = ""
    match = re.search(
        r"\b(in[\s-]?scope|eligible\s+assets?|eligible\s+targets?|program\s+scope|scope)\b",
        text,
        re.IGNORECASE,
    )
    if match:
        scope_section = text[match.start() : match.start() + 2500]
    else:
        return []

    items: list[str] = []
    seen: set[str] = set()
    root = extract_domain(domain)
    for token in SCOPE_DOMAIN_RE.findall(scope_section):
        lower = token.lower().strip(".")
        if lower.endswith(NON_SCOPE_EXTENSIONS):
            continue
        # Only keep items belonging to the company domain or explicit wildcard patterns
        if lower.startswith("*.") or lower == root or lower.endswith(f".{root}"):
            if lower not in seen:
                seen.add(lower)
                items.append(lower)
        if len(items) >= 20:
            break
    return items


def extract_launch_date_evidence(
    candidate: DiscoveryCandidate,
    crawl: CrawlResult,
    freshness_window_days: int = 120,
    today: date | None = None,
) -> tuple[str, str, str, bool, str]:
    """Determine best-supported launch date WITHOUT confusing search indexing dates for launch dates.

    Returns:
        (evidence_launch_date, launch_date_source, launch_evidence_text, is_genuinely_new, newness_confidence)
    """
    ref_today = today or datetime.now(timezone.utc).date()

    def _is_recent(iso_date: str) -> bool:
        try:
            d = date.fromisoformat(iso_date)
        except ValueError:
            return False
        delta = (ref_today - d).days
        # Allow 1-day clock skew forward
        return -1 <= delta <= freshness_window_days

    # 1. Explicit launch-phrase + date in official page body text (strongest evidence!)
    text = crawl.text or ""
    for match in LAUNCH_CONTEXT_RE.finditer(text):
        start = max(0, match.start() - 40)
        end = min(len(text), match.end() + 140)
        window = normalize_whitespace(text[start:end])
        for date_pat in DATE_PATTERNS:
            dm = date_pat.search(window)
            if dm:
                iso = parse_date_to_iso(dm.group(1))
                if iso:
                    recent = _is_recent(iso)
                    return iso, "page_text", window[:240], recent, ("high" if recent else "high")

    # 2. Structured JSON-LD or article published metadata on the official page
    if "json_ld_published" in crawl.meta_dates:
        iso = crawl.meta_dates["json_ld_published"]
        recent = _is_recent(iso)
        return iso, "json_ld", f"JSON-LD datePublished: {iso}", recent, "high"

    if "meta_published" in crawl.meta_dates:
        iso = crawl.meta_dates["meta_published"]
        recent = _is_recent(iso)
        return iso, "meta_published", f"HTML meta published date: {iso}", recent, "medium"

    # 3. Feed / GitHub API creation date (NOT search indexing date!)
    if candidate.source_published_at and candidate.source_date_kind in ("rss_pubdate", "github_created"):
        iso = parse_date_to_iso(candidate.source_published_at)
        if iso:
            recent = _is_recent(iso)
            source_label = "rss_pubdate" if candidate.source_date_kind == "rss_pubdate" else "github_api"
            return iso, source_label, f"{source_label}: {iso} ({candidate.source})", recent, "medium"

    # 4. Semantic <time> tag or modified meta date (weaker — could be a policy edit, not launch)
    if "time_tag" in crawl.meta_dates:
        iso = crawl.meta_dates["time_tag"]
        recent = _is_recent(iso)
        return iso, "page_time_tag", f"HTML <time> date: {iso}", recent, "low"

    if "json_ld_modified" in crawl.meta_dates or "meta_modified" in crawl.meta_dates:
        iso = crawl.meta_dates.get("json_ld_modified") or crawl.meta_dates.get("meta_modified", "")
        recent = _is_recent(iso)
        return iso, "page_modified", f"Last modified date (not confirmed launch): {iso}", False, "low"

    # 5. Explicitly DO NOT trust search indexing dates as launch dates!
    if candidate.source_date_kind == "search_indexed":
        return (
            "",
            "unknown",
            f"Only search indexing date available ({candidate.source_published_at or 'n/a'}); not treated as launch date.",
            False,
            "low",
        )

    return "", "unknown", "No explicit launch date evidence found on page.", False, "low"


class Verifier:
    """Verifies candidate discovery pages and extracts structured evidence."""

    def __init__(self, keywords: dict[str, Any], freshness_window_days: int = 120) -> None:
        self.keywords = keywords
        self.freshness_window_days = freshness_window_days
        self.rules = keywords.get("classification_rules", {})
        self.platform_map: dict[str, list[str]] = keywords.get("third_party_platforms", {})

    def verify(
        self,
        candidate: DiscoveryCandidate,
        crawl: CrawlResult,
        *,
        today: date | None = None,
    ) -> VerificationResult:
        """Perform all verification checks and return evidence-backed VerificationResult."""
        final_url = crawl.final_url or candidate.url
        domain = extract_domain(final_url) or candidate.domain
        company_name = candidate.company_name or infer_company_name(domain, crawl.title or candidate.title)
        lower_text = (crawl.text or "").lower()
        notes: list[str] = []

        # Aggregate evidence URLs cleanly
        evidence_urls = dedupe_urls(
            [
                final_url,
                candidate.url,
                candidate.announcement_url,
                *candidate.evidence_urls,
                *crawl.well_known.found_urls,
                *crawl.well_known.policy_urls[:3],
            ]
        )

        # Accessibility
        if not crawl.accessible:
            if crawl.blocked_by_robots:
                notes.append("Page blocked by robots.txt; not fetched.")
            elif crawl.error:
                notes.append(f"Page inaccessible: {crawl.error}")
            else:
                notes.append(f"Page returned HTTP {crawl.status_code}.")

        # Third-party platform detection across URL, redirects, policy links, and submission CTAs
        platform_name, platform_url = detect_third_party_platform(
            [final_url, candidate.url, *crawl.redirect_chain, *crawl.well_known.policy_urls],
            self.platform_map,
        )
        if not platform_name:
            # Also detect obvious submission CTA links pointing to a third-party platform
            for out_url in crawl.outbound_links:
                p_name, p_url = detect_third_party_platform([out_url], self.platform_map)
                if p_name:
                    # Only classify as third-party hosted when the page clearly links to it as its program
                    host_path = p_url.lower()
                    if any(
                        tok in lower_text
                        for tok in (
                            f"via {p_name.replace('_', ' ')}",
                            f"on {p_name.replace('_', ' ')}",
                            f"through {p_name.replace('_', ' ')}",
                            f"hosted on {p_name.replace('_', ' ')}",
                            f"{p_name.replace('_', '')} program",
                            "submit your report on",
                            "submit reports on",
                            "submit a report through",
                        )
                    ) or domain.split(".")[0] in host_path:
                        platform_name, platform_url = p_name, p_url
                        break

        if platform_name:
            notes.append(f"Third-party platform detected: {platform_name} ({platform_url}).")
            if platform_url not in evidence_urls:
                evidence_urls.append(platform_url)

        # Contact extraction (prefer RFC 9116 security.txt contacts, else security email on page)
        security_contact = ""
        if crawl.well_known.contacts:
            security_contact = crawl.well_known.contacts[0]
        else:
            emails = EMAIL_RE.findall(crawl.text or "")
            preferred = [e for e in emails if any(k in e.lower() for k in ("security", "bounty", "vuln", "disclosure", "psirt", "cert"))]
            security_contact = preferred[0] if preferred else (emails[0] if emails else "")

        # Reward verification
        severity_table, reward_mentions, reward_summary = extract_reward_evidence(crawl.text, crawl.raw_html)
        no_bounty_signals = [s.lower() for s in self.rules.get("no_bounty_signals", [])]
        has_explicit_no_bounty = any(sig in lower_text for sig in no_bounty_signals)

        bounty_strong = [s.lower() for s in self.rules.get("bounty_strong_signals", [])]
        has_bounty_phrase = any(sig in lower_text for sig in bounty_strong)

        # security.txt alone MUST NOT prove a paid bug bounty
        security_txt_only = (
            is_well_known_path(final_url)
            and "security.txt" in final_url.lower()
            and not crawl.well_known.bugbounty_txt_url
            and not crawl.well_known.policy_urls
        )
        if security_txt_only:
            notes.append("Only security.txt found; security.txt alone does not verify a paid bounty.")

        # Monetary rewards are verified ONLY if concrete dollar/currency amounts exist near reward context
        # (or a non-empty severity reward table), and there is no explicit "no monetary reward" statement.
        rewards_verified = (
            crawl.accessible
            and not security_txt_only
            and not has_explicit_no_bounty
            and (bool(severity_table) or (bool(reward_mentions) and has_bounty_phrase))
        )
        if has_explicit_no_bounty:
            notes.append("Policy explicitly states no monetary/bounty rewards are offered.")
            rewards_verified = False
        elif rewards_verified:
            notes.append(f"Verified reward evidence on page: {reward_summary}")
        elif has_bounty_phrase and not reward_mentions:
            notes.append("Mentions bounty/reward wording without concrete verified monetary amounts.")

        # Program status / accepting reports
        closed_signals = [s.lower() for s in self.rules.get("closed_program_signals", [])]
        is_closed = any(sig in lower_text for sig in closed_signals)
        if is_closed:
            notes.append("Policy appears closed, paused, or deprecated.")

        accept_signals = [s.lower() for s in self.rules.get("accepting_reports_signals", [])]
        accepting_reports = crawl.accessible and not is_closed and (
            any(sig in lower_text for sig in accept_signals) or bool(security_contact)
        )

        # Scope extraction
        scope_items = extract_scope_items(crawl.text, domain)

        # Launch date & newness verification
        launch_date, launch_source, launch_evidence, is_new, newness_conf = extract_launch_date_evidence(
            candidate,
            crawl,
            freshness_window_days=self.freshness_window_days,
            today=today,
        )
        if launch_date:
            notes.append(f"Launch evidence date {launch_date} (source: {launch_source}).")
        else:
            notes.append(launch_evidence)

        fingerprint = compute_content_fingerprint(domain, crawl.text, reward_summary)

        return VerificationResult(
            page_accessible=crawl.accessible,
            accepting_reports=accepting_reports,
            rewards_verified=rewards_verified,
            reward_summary=reward_summary,
            reward_mentions=reward_mentions,
            severity_table=severity_table,
            has_explicit_no_bounty=has_explicit_no_bounty,
            is_closed_or_paused=is_closed,
            third_party_platform=platform_name,
            third_party_url=platform_url,
            security_contact=security_contact,
            scope_items=scope_items,
            company_name=company_name,
            domain=domain,
            program_url=final_url,
            announcement_url=candidate.announcement_url or final_url,
            evidence_launch_date=launch_date,
            launch_date_source=launch_source,
            launch_evidence_text=launch_evidence,
            is_genuinely_new=is_new,
            newness_confidence=newness_conf,
            security_txt_only=security_txt_only,
            evidence_urls=evidence_urls,
            verification_notes=notes,
            content_fingerprint=fingerprint,
        )
