"""Direct company domain monitoring for well-known security/bugbounty files and policy pages."""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urljoin

from database.models import DiscoveryCandidate
from engine.crawler import Crawler
from engine.normalizer import extract_domain, normalize_url

logger = logging.getLogger(__name__)

DEFAULT_POLICY_PATHS = (
    "/security",
    "/security/bug-bounty",
    "/bug-bounty",
    "/bugbounty",
    "/responsible-disclosure",
    "/vulnerability-disclosure",
    "/security-policy",
)


class CompanyPagesDiscovery:
    """Probes seed company domains directly for well-known files and policy pages."""

    def __init__(
        self,
        crawler: Crawler,
        config: dict[str, Any] | None = None,
    ) -> None:
        self.crawler = crawler
        self.config = config or {}

    def discover(self, extra_domains: list[str] | None = None, max_items: int = 25) -> list[DiscoveryCandidate]:
        if not self.config.get("enabled", True):
            return []

        raw_domains = list(self.config.get("seed_domains", []))
        if extra_domains:
            raw_domains.extend(extra_domains)

        policy_paths = self.config.get("candidate_policy_paths", list(DEFAULT_POLICY_PATHS))
        candidates: list[DiscoveryCandidate] = []
        seen_domains: set[str] = set()

        for raw in raw_domains:
            if len(candidates) >= max_items:
                break
            domain = extract_domain(raw)
            if not domain or domain in seen_domains:
                continue
            seen_domains.add(domain)

            origin = raw.strip() if "://" in raw else f"https://{domain}"
            wk = self.crawler.probe_well_known(origin)

            # Prefer explicit Policy URL from security.txt / bugbounty.txt, then bugbounty.txt itself
            target_url = ""
            if wk.policy_urls:
                target_url = wk.policy_urls[0]
            elif wk.bugbounty_txt_url:
                target_url = wk.bugbounty_txt_url
            else:
                # Probe common direct security/bug-bounty HTML pages
                for path in policy_paths:
                    probe_url = normalize_url(urljoin(origin.rstrip("/") + "/", path.lstrip("/")))
                    if not probe_url:
                        continue
                    resp = self.crawler.http_client.get(probe_url)
                    if resp.ok and ("bug" in resp.text.lower() or "vulnerability" in resp.text.lower()):
                        target_url = normalize_url(resp.final_url) or probe_url
                        break

            # Fall back to security.txt URL (verifier/classifier will NOT treat it alone as a paid bounty!)
            if not target_url and wk.security_txt_url:
                target_url = wk.security_txt_url

            if not target_url:
                continue

            evidence = list(dict.fromkeys([target_url, *wk.found_urls, *wk.policy_urls[:3]]))
            candidates.append(
                DiscoveryCandidate(
                    url=target_url,
                    source="company_pages",
                    domain=domain,
                    title=f"{domain} security policy",
                    snippet=wk.raw_text_snippets.get(wk.bugbounty_txt_url or wk.security_txt_url, "")[:300],
                    announcement_url=target_url,
                    evidence_urls=evidence,
                    raw_metadata={
                        "well_known_found": wk.found_urls,
                        "contacts": wk.contacts,
                    },
                )
            )

        logger.info("Company page discovery produced %d candidates", len(candidates))
        return candidates
