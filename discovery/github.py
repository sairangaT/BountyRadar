"""GitHub public API discovery for newly launched bug bounty announcements and security.txt repos."""

from __future__ import annotations

import logging
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from database.models import DiscoveryCandidate
from engine.http_client import SafeHttpClient
from engine.normalizer import extract_domain, normalize_url, parse_date_to_iso

logger = logging.getLogger(__name__)

URL_RE = re.compile(r"https?://[^\s<>\"')\]}]+")
NON_PROGRAM_HOSTS = {
    "github.com",
    "raw.githubusercontent.com",
    "gist.github.com",
    "avatars.githubusercontent.com",
    "shields.io",
    "img.shields.io",
    "twitter.com",
    "x.com",
    "linkedin.com",
    "youtube.com",
}


def _extract_external_urls(text: str) -> list[str]:
    """Pull plausible external company URLs out of README/issue bodies."""
    found: list[str] = []
    for match in URL_RE.findall(text or ""):
        cleaned = match.rstrip(".,;:!?")
        norm = normalize_url(cleaned)
        if not norm:
            continue
        dom = extract_domain(norm)
        if not dom or dom in NON_PROGRAM_HOSTS:
            continue
        if norm not in found:
            found.append(norm)
    return found


class GitHubDiscovery:
    """Queries the official GitHub REST API for recent bug bounty repositories and issues."""

    API_BASE = "https://api.github.com"

    def __init__(
        self,
        http_client: SafeHttpClient,
        config: dict[str, Any] | None = None,
        keywords: dict[str, Any] | None = None,
        token: str | None = None,
    ) -> None:
        self.http_client = http_client
        self.config = config or {}
        self.keywords = keywords or {}
        self.token = token if token is not None else os.getenv("GITHUB_TOKEN", "")

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def discover(self, max_items: int = 25) -> list[DiscoveryCandidate]:
        """Run configured GitHub repository/issue searches and return discovery candidates."""
        if not self.config.get("enabled", True):
            return []

        lookback_days = int(self.config.get("lookback_days", 90))
        since_date = (datetime.now(timezone.utc) - timedelta(days=lookback_days)).date().isoformat()
        per_page = min(int(self.config.get("per_page", 20)), 50)
        gh_queries = self.keywords.get("github_queries", {})

        candidates: list[DiscoveryCandidate] = []
        seen_urls: set[str] = set()

        for template in gh_queries.get("repositories", []):
            if len(candidates) >= max_items:
                break
            query = template.format(since_date=since_date)
            for cand in self._search_repositories(query, per_page=per_page):
                if cand.url not in seen_urls:
                    seen_urls.add(cand.url)
                    candidates.append(cand)
                if len(candidates) >= max_items:
                    break

        for template in gh_queries.get("issues", []):
            if len(candidates) >= max_items:
                break
            query = template.format(since_date=since_date)
            for cand in self._search_issues(query, per_page=per_page):
                if cand.url not in seen_urls:
                    seen_urls.add(cand.url)
                    candidates.append(cand)
                if len(candidates) >= max_items:
                    break

        logger.info("GitHub discovery produced %d candidates", len(candidates))
        return candidates

    def _search_repositories(self, query: str, per_page: int) -> list[DiscoveryCandidate]:
        resp = self.http_client.get(
            f"{self.API_BASE}/search/repositories",
            headers=self._headers(),
            params={"q": query, "sort": "updated", "order": "desc", "per_page": per_page},
            check_robots=False,
        )
        if not resp.ok:
            logger.warning("GitHub repo search failed (%s): %s", resp.status_code, resp.error or query)
            return []
        try:
            import json

            payload = json.loads(resp.text)
        except Exception as exc:
            logger.warning("Invalid GitHub repo JSON: %s", exc)
            return []

        results: list[DiscoveryCandidate] = []
        for item in payload.get("items", []):
            html_url = normalize_url(item.get("html_url", ""))
            homepage = normalize_url(item.get("homepage", ""))
            description = (item.get("description") or "").strip()
            full_name = item.get("full_name") or ""
            created_at = parse_date_to_iso(item.get("created_at", ""))

            # Prefer the official company homepage when present and external;
            # keep GitHub repo URL as announcement/evidence URL.
            target_url = homepage if homepage and extract_domain(homepage) not in NON_PROGRAM_HOSTS else html_url
            if not target_url:
                continue

            evidence = [u for u in (html_url, target_url) if u]
            results.append(
                DiscoveryCandidate(
                    url=target_url,
                    source="github:repos",
                    company_name=full_name.split("/")[0] if "/" in full_name else full_name,
                    domain=extract_domain(target_url),
                    title=full_name,
                    snippet=description[:500],
                    announcement_url=html_url,
                    source_published_at=created_at,
                    source_date_kind="github_created" if created_at else "",
                    evidence_urls=evidence,
                    raw_metadata={"query": query, "stars": item.get("stargazers_count", 0)},
                )
            )
        return results

    def _search_issues(self, query: str, per_page: int) -> list[DiscoveryCandidate]:
        resp = self.http_client.get(
            f"{self.API_BASE}/search/issues",
            headers=self._headers(),
            params={"q": query, "sort": "created", "order": "desc", "per_page": per_page},
            check_robots=False,
        )
        if not resp.ok:
            logger.warning("GitHub issue search failed (%s): %s", resp.status_code, resp.error or query)
            return []
        try:
            import json

            payload = json.loads(resp.text)
        except Exception as exc:
            logger.warning("Invalid GitHub issue JSON: %s", exc)
            return []

        results: list[DiscoveryCandidate] = []
        for item in payload.get("items", []):
            issue_url = normalize_url(item.get("html_url", ""))
            title = (item.get("title") or "").strip()
            body = (item.get("body") or "").strip()
            created_at = parse_date_to_iso(item.get("created_at", ""))
            external_urls = _extract_external_urls(body)
            target_url = external_urls[0] if external_urls else issue_url
            if not target_url:
                continue

            evidence = [u for u in [issue_url, target_url] if u]
            results.append(
                DiscoveryCandidate(
                    url=target_url,
                    source="github:issues",
                    domain=extract_domain(target_url),
                    title=title[:200],
                    snippet=body[:500],
                    announcement_url=issue_url,
                    source_published_at=created_at,
                    source_date_kind="github_created" if created_at else "",
                    evidence_urls=evidence,
                    raw_metadata={"query": query, "linked_urls": external_urls[:5]},
                )
            )
        return results
