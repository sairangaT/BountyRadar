"""RSS and Atom feed discovery for bug bounty and security.txt announcements."""

from __future__ import annotations

import logging
import re
import xml.etree.ElementTree as ET
from typing import Any

from database.models import DiscoveryCandidate
from engine.http_client import SafeHttpClient
from engine.normalizer import extract_domain, normalize_url, parse_date_to_iso

logger = logging.getLogger(__name__)

URL_RE = re.compile(r"https?://[^\s<>\"')\]}]+")
AGGREGATOR_HOSTS = {
    "news.ycombinator.com",
    "hnrss.org",
    "reddit.com",
    "redd.it",
}


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1].lower() if "}" in tag else tag.lower()


def parse_feed_xml(xml_text: str) -> list[dict[str, str]]:
    """Parse RSS 2.0 or Atom XML into uniform item dicts using stdlib ElementTree."""
    if not (xml_text or "").strip():
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        logger.warning("Failed to parse RSS/Atom XML: %s", exc)
        return []

    items: list[dict[str, str]] = []
    root_tag = _strip_ns(root.tag)

    # RSS 2.0 (<rss><channel><item>)
    if root_tag == "rss" or root.find("channel") is not None:
        channel = root.find("channel")
        nodes = channel.findall("item") if channel is not None else root.findall(".//item")
        for node in nodes:
            entry = {"title": "", "link": "", "summary": "", "published": ""}
            for child in node:
                name = _strip_ns(child.tag)
                text = (child.text or "").strip()
                if name == "title":
                    entry["title"] = text
                elif name == "link" and text:
                    entry["link"] = text
                elif name in ("description", "encoded") and not entry["summary"]:
                    entry["summary"] = text
                elif name in ("pubdate", "date", "published", "updated") and not entry["published"]:
                    entry["published"] = text
            items.append(entry)
        return items

    # Atom (<feed><entry>)
    for node in root:
        if _strip_ns(node.tag) != "entry":
            continue
        entry = {"title": "", "link": "", "summary": "", "published": ""}
        for child in node:
            name = _strip_ns(child.tag)
            text = (child.text or "").strip()
            if name == "title":
                entry["title"] = text
            elif name == "link":
                href = (child.attrib.get("href") or "").strip()
                rel = (child.attrib.get("rel") or "alternate").lower()
                if href and (rel == "alternate" or not entry["link"]):
                    entry["link"] = href
                elif text and not entry["link"]:
                    entry["link"] = text
            elif name in ("summary", "content") and not entry["summary"]:
                entry["summary"] = text
            elif name in ("published", "updated") and not entry["published"]:
                entry["published"] = text
        items.append(entry)

    return items


def _extract_primary_target_url(link: str, summary: str) -> str:
    """When a feed item points to HN/Reddit discussion, prefer the external company link."""
    norm_link = normalize_url(link)
    if norm_link and extract_domain(norm_link) not in AGGREGATOR_HOSTS:
        return norm_link
    for match in URL_RE.findall(summary or ""):
        cleaned = match.rstrip(".,;:!?")
        norm = normalize_url(cleaned)
        if norm and extract_domain(norm) not in AGGREGATOR_HOSTS:
            return norm
    return norm_link


class RSSDiscovery:
    """Fetches and keyword-filters configured public RSS/Atom feeds."""

    def __init__(
        self,
        http_client: SafeHttpClient,
        config: dict[str, Any] | None = None,
        keywords: dict[str, Any] | None = None,
    ) -> None:
        self.http_client = http_client
        self.config = config or {}
        self.keywords = keywords or {}

    def discover(self, max_items: int = 25) -> list[DiscoveryCandidate]:
        if not self.config.get("enabled", True):
            return []

        feeds = self.config.get("feeds", [])
        match_terms = [t.lower() for t in self.keywords.get("rss_match_keywords", ["bug bounty"])]
        candidates: list[DiscoveryCandidate] = []
        seen_urls: set[str] = set()

        for feed in feeds:
            if len(candidates) >= max_items:
                break
            feed_url = (feed.get("url") or "").strip()
            feed_name = (feed.get("name") or feed_url).strip()
            if not feed_url:
                continue

            resp = self.http_client.get(feed_url, check_robots=False)
            if not resp.ok:
                logger.warning("RSS fetch failed for %s (%s): %s", feed_name, resp.status_code, resp.error)
                continue

            for entry in parse_feed_xml(resp.text):
                haystack = f"{entry['title']} {entry['summary']}".lower()
                if match_terms and not any(term in haystack for term in match_terms):
                    continue

                announcement_url = normalize_url(entry["link"])
                target_url = _extract_primary_target_url(entry["link"], entry["summary"])
                if not target_url or target_url in seen_urls:
                    continue
                seen_urls.add(target_url)

                published = parse_date_to_iso(entry["published"])
                evidence = [u for u in (announcement_url, target_url, normalize_url(feed_url)) if u]
                # Preserve insertion order without duplicates
                deduped_evidence = list(dict.fromkeys(evidence))

                candidates.append(
                    DiscoveryCandidate(
                        url=target_url,
                        source=f"rss:{feed_name}",
                        domain=extract_domain(target_url),
                        title=entry["title"][:240],
                        snippet=re.sub(r"<[^>]+>", " ", entry["summary"])[:500].strip(),
                        announcement_url=announcement_url or target_url,
                        source_published_at=published,
                        source_date_kind="rss_pubdate" if published else "",
                        evidence_urls=deduped_evidence,
                        raw_metadata={"feed": feed_name, "category": feed.get("category", "")},
                    )
                )
                if len(candidates) >= max_items:
                    break

        logger.info("RSS discovery produced %d candidates", len(candidates))
        return candidates
