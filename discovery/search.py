"""Permitted Search API discovery (Brave Search, Serper, Google CSE, or self-hosted SearXNG).

Never scrapes raw Google/Bing HTML search result pages.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any

from database.models import DiscoveryCandidate
from engine.http_client import SafeHttpClient
from engine.normalizer import extract_domain, normalize_url, parse_date_to_iso

logger = logging.getLogger(__name__)


def build_queries(keywords: dict[str, Any], recency_after_date: str = "") -> list[str]:
    """Assemble search queries from keywords.yaml templates."""
    sq = keywords.get("search_queries", {})
    queries: list[str] = []
    if recency_after_date:
        for tpl in sq.get("recent_templates", []):
            queries.append(tpl.format(after_date=recency_after_date))
    queries.extend(sq.get("exact_launch_phrases", []))
    queries.extend(sq.get("url_dorks", []))
    return queries


class SearchDiscovery:
    """Queries configured permitted search APIs using credentials from env vars."""

    def __init__(
        self,
        http_client: SafeHttpClient,
        config: dict[str, Any] | None = None,
        keywords: dict[str, Any] | None = None,
    ) -> None:
        self.http_client = http_client
        self.config = config or {}
        self.keywords = keywords or {}

    def _active_provider(self) -> str:
        providers = self.config.get("providers", ["brave", "serper", "google_cse", "searxng"])
        for provider in providers:
            p = provider.lower()
            if p == "brave" and os.getenv("BRAVE_SEARCH_API_KEY"):
                return "brave"
            if p == "serper" and os.getenv("SERPER_API_KEY"):
                return "serper"
            if p == "google_cse" and os.getenv("GOOGLE_CSE_API_KEY") and os.getenv("GOOGLE_CSE_CX"):
                return "google_cse"
            if p == "searxng" and os.getenv("SEARXNG_BASE_URL"):
                return "searxng"
        return ""

    def discover(self, max_items: int = 25) -> list[DiscoveryCandidate]:
        if not self.config.get("enabled", True):
            return []

        provider = self._active_provider()
        if not provider:
            logger.info(
                "No permitted search API key configured (BRAVE_SEARCH_API_KEY, "
                "SERPER_API_KEY, GOOGLE_CSE_API_KEY/GOOGLE_CSE_CX, or SEARXNG_BASE_URL). "
                "Skipping search discovery."
            )
            return []

        max_queries = int(self.config.get("max_queries_per_run", 8))
        count = min(int(self.config.get("results_per_query", 10)), 20)
        recency_after = str(self.config.get("recency_after_date", "")).strip()
        queries = build_queries(self.keywords, recency_after_date=recency_after)[:max_queries]

        candidates: list[DiscoveryCandidate] = []
        seen_urls: set[str] = set()

        for query in queries:
            if len(candidates) >= max_items:
                break
            batch = self._execute_query(provider, query, count)
            for cand in batch:
                if cand.url in seen_urls:
                    continue
                seen_urls.add(cand.url)
                candidates.append(cand)
                if len(candidates) >= max_items:
                    break

        logger.info("Search discovery (%s) produced %d candidates", provider, len(candidates))
        return candidates

    def _execute_query(self, provider: str, query: str, count: int) -> list[DiscoveryCandidate]:
        if provider == "brave":
            return self._query_brave(query, count)
        if provider == "serper":
            return self._query_serper(query, count)
        if provider == "google_cse":
            return self._query_google_cse(query, count)
        if provider == "searxng":
            return self._query_searxng(query, count)
        return []

    def _query_brave(self, query: str, count: int) -> list[DiscoveryCandidate]:
        api_key = os.getenv("BRAVE_SEARCH_API_KEY", "")
        resp = self.http_client.get(
            "https://api.search.brave.com/res/v1/web/search",
            headers={"X-Subscription-Token": api_key, "Accept": "application/json"},
            params={"q": query, "count": count},
            check_robots=False,
        )
        if not resp.ok:
            logger.warning("Brave Search failed (%s): %s", resp.status_code, resp.error)
            return []
        try:
            data = json.loads(resp.text)
        except json.JSONDecodeError:
            return []

        results: list[DiscoveryCandidate] = []
        for item in (data.get("web") or {}).get("results", []):
            url = normalize_url(item.get("url", ""))
            if not url:
                continue
            age = parse_date_to_iso(item.get("page_age", ""))
            # Search result age is treated explicitly as indexing metadata, NOT launch proof.
            results.append(
                DiscoveryCandidate(
                    url=url,
                    source="search:brave",
                    domain=extract_domain(url),
                    title=(item.get("title") or "")[:240],
                    snippet=(item.get("description") or "")[:500],
                    announcement_url=url,
                    source_published_at=age,
                    source_date_kind="search_indexed" if age else "",
                    evidence_urls=[url],
                    raw_metadata={"query": query},
                )
            )
        return results

    def _query_serper(self, query: str, count: int) -> list[DiscoveryCandidate]:
        """Query Serper.dev Google Search JSON API (permitted API)."""
        import httpx

        api_key = os.getenv("SERPER_API_KEY", "")
        try:
            resp = httpx.post(
                "https://google.serper.dev/search",
                headers={"X-API-KEY": api_key, "Content-Type": "application/json"},
                json={"q": query, "num": count},
                timeout=self.http_client.timeout_seconds,
            )
            if resp.status_code != 200:
                logger.warning("Serper API failed (%s)", resp.status_code)
                return []
            data = resp.json()
        except httpx.HTTPError as exc:
            logger.warning("Serper API error: %s", exc)
            return []

        results: list[DiscoveryCandidate] = []
        for item in data.get("organic", []):
            url = normalize_url(item.get("link", ""))
            if not url:
                continue
            date_val = parse_date_to_iso(item.get("date", ""))
            results.append(
                DiscoveryCandidate(
                    url=url,
                    source="search:serper",
                    domain=extract_domain(url),
                    title=(item.get("title") or "")[:240],
                    snippet=(item.get("snippet") or "")[:500],
                    announcement_url=url,
                    source_published_at=date_val,
                    source_date_kind="search_indexed" if date_val else "",
                    evidence_urls=[url],
                    raw_metadata={"query": query},
                )
            )
        return results

    def _query_google_cse(self, query: str, count: int) -> list[DiscoveryCandidate]:
        api_key = os.getenv("GOOGLE_CSE_API_KEY", "")
        cx = os.getenv("GOOGLE_CSE_CX", "")
        resp = self.http_client.get(
            "https://www.googleapis.com/customsearch/v1",
            params={"key": api_key, "cx": cx, "q": query, "num": min(count, 10)},
            check_robots=False,
        )
        if not resp.ok:
            logger.warning("Google CSE failed (%s): %s", resp.status_code, resp.error)
            return []
        try:
            data = json.loads(resp.text)
        except json.JSONDecodeError:
            return []

        results: list[DiscoveryCandidate] = []
        for item in data.get("items", []):
            url = normalize_url(item.get("link", ""))
            if not url:
                continue
            results.append(
                DiscoveryCandidate(
                    url=url,
                    source="search:google_cse",
                    domain=extract_domain(url),
                    title=(item.get("title") or "")[:240],
                    snippet=(item.get("snippet") or "")[:500],
                    announcement_url=url,
                    source_date_kind="",
                    evidence_urls=[url],
                    raw_metadata={"query": query},
                )
            )
        return results

    def _query_searxng(self, query: str, count: int) -> list[DiscoveryCandidate]:
        base = os.getenv("SEARXNG_BASE_URL", "").rstrip("/")
        if not base:
            return []
        resp = self.http_client.get(
            f"{base}/search",
            params={"q": query, "format": "json"},
            check_robots=False,
        )
        if not resp.ok:
            logger.warning("SearXNG failed (%s): %s", resp.status_code, resp.error)
            return []
        try:
            data = json.loads(resp.text)
        except json.JSONDecodeError:
            return []

        results: list[DiscoveryCandidate] = []
        for item in data.get("results", [])[:count]:
            url = normalize_url(item.get("url", ""))
            if not url:
                continue
            pub = parse_date_to_iso(str(item.get("publishedDate") or ""))
            results.append(
                DiscoveryCandidate(
                    url=url,
                    source="search:searxng",
                    domain=extract_domain(url),
                    title=(item.get("title") or "")[:240],
                    snippet=(item.get("content") or "")[:500],
                    announcement_url=url,
                    source_published_at=pub,
                    source_date_kind="search_indexed" if pub else "",
                    evidence_urls=[url],
                    raw_metadata={"query": query},
                )
            )
        return results
