"""Page crawler, HTML extractor, JSON-LD date parser, and RFC 9116 security.txt checker."""

from __future__ import annotations

import json
import logging
import re
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from database.models import CrawlResult, WellKnownFindings
from engine.http_client import SafeHttpClient
from engine.normalizer import (
    SHARED_CODE_AND_CONTENT_HOSTS,
    WELL_KNOWN_PATHS,
    dedupe_urls,
    extract_domain,
    is_well_known_path,
    normalize_url,
    normalize_whitespace,
    parse_date_to_iso,
)

logger = logging.getLogger(__name__)

# Valid RFC 9116 field keys (plus common bugbounty.txt variants)
SECURITY_TXT_FIELD_RE = re.compile(
    r"^(Contact|Expires|Encryption|Acknowledgments|Acknowledgements|Preferred-Languages|Canonical|Policy|Hiring|CSAF)\s*:\s*(.+)$",
    re.IGNORECASE,
)


def parse_security_txt(text: str, source_url: str = "") -> dict[str, list[str] | str]:
    """Parse RFC 9116 security.txt / bugbounty.txt fields safely."""
    parsed: dict[str, list[str] | str] = {
        "contacts": [],
        "policy_urls": [],
        "acknowledgments_urls": [],
        "canonical_urls": [],
        "encryption_urls": [],
        "expires": "",
        "preferred_languages": "",
    }
    if not text:
        return parsed

    # Reject obvious HTML 200-soft-404 pages masquerading as security.txt
    lower_head = text.lstrip()[:300].lower()
    if lower_head.startswith("<!doctype html") or "<html" in lower_head or "<head" in lower_head:
        return parsed

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = SECURITY_TXT_FIELD_RE.match(line)
        if not match:
            continue
        key = match.group(1).lower()
        val = match.group(2).strip()
        if key == "contact":
            contacts = parsed["contacts"]
            assert isinstance(contacts, list)
            contacts.append(val)
        elif key == "policy":
            policy_urls = parsed["policy_urls"]
            assert isinstance(policy_urls, list)
            norm = normalize_url(val, base_url=source_url)
            if norm:
                policy_urls.append(norm)
        elif key in ("acknowledgments", "acknowledgements"):
            ack_urls = parsed["acknowledgments_urls"]
            assert isinstance(ack_urls, list)
            norm = normalize_url(val, base_url=source_url)
            if norm:
                ack_urls.append(norm)
        elif key == "canonical":
            canon_urls = parsed["canonical_urls"]
            assert isinstance(canon_urls, list)
            norm = normalize_url(val, base_url=source_url)
            if norm:
                canon_urls.append(norm)
        elif key == "encryption":
            enc_urls = parsed["encryption_urls"]
            assert isinstance(enc_urls, list)
            enc_urls.append(val)
        elif key == "expires" and not parsed["expires"]:
            parsed["expires"] = val
        elif key == "preferred-languages" and not parsed["preferred_languages"]:
            parsed["preferred_languages"] = val

    return parsed


def looks_like_security_txt(text: str, content_type: str = "") -> bool:
    """Return True if a response body is plausibly a real security.txt/bugbounty.txt file."""
    lower_head = (text or "").lstrip()[:300].lower()
    if lower_head.startswith("<!doctype html") or "<html" in lower_head or "<body" in lower_head:
        return False
    if "html" in (content_type or "").lower():
        return False
    if not text.strip():
        return False
    lower = text.lower()
    return (
        "contact:" in lower
        or "policy:" in lower
        or "bug bounty" in lower
        or "vulnerability disclosure" in lower
        or "responsible disclosure" in lower
    )


def extract_meta_dates(soup: BeautifulSoup) -> dict[str, str]:
    """Extract publication/modification dates from meta tags, time elements, and JSON-LD."""
    dates: dict[str, str] = {}

    meta_keys = (
        ("meta_published", ("article:published_time", "og:published_time", "datepublished", "pubdate", "publishdate", "dc.date.issued")),
        ("meta_modified", ("article:modified_time", "og:updated_time", "datemodified", "last-modified", "dc.date.modified")),
    )
    for bucket, names in meta_keys:
        if bucket in dates:
            continue
        for meta in soup.find_all("meta"):
            key = (meta.get("property") or meta.get("name") or meta.get("itemprop") or "").strip().lower()
            if key in names:
                iso = parse_date_to_iso(meta.get("content") or "")
                if iso:
                    dates[bucket] = iso
                    break

    # JSON-LD structured data
    for script in soup.find_all("script", type=lambda t: bool(t and "ld+json" in t.lower())):
        raw_json = script.string or script.get_text() or ""
        if not raw_json.strip():
            continue
        try:
            data = json.loads(raw_json)
        except json.JSONDecodeError:
            continue
        _collect_jsonld_dates(data, dates)

    # First semantic <time datetime="...">
    if "time_tag" not in dates:
        for time_el in soup.find_all("time"):
            iso = parse_date_to_iso(time_el.get("datetime") or time_el.get_text() or "")
            if iso:
                dates["time_tag"] = iso
                break

    return dates


def _collect_jsonld_dates(node: object, dates: dict[str, str]) -> None:
    if isinstance(node, list):
        for item in node:
            _collect_jsonld_dates(item, dates)
    elif isinstance(node, dict):
        if "datePublished" in node and "json_ld_published" not in dates:
            iso = parse_date_to_iso(str(node["datePublished"]))
            if iso:
                dates["json_ld_published"] = iso
        if "dateModified" in node and "json_ld_modified" not in dates:
            iso = parse_date_to_iso(str(node["dateModified"]))
            if iso:
                dates["json_ld_modified"] = iso
        for val in node.values():
            if isinstance(val, (dict, list)):
                _collect_jsonld_dates(val, dates)


class Crawler:
    """Fetches candidate policy pages and probes well-known security/bugbounty files."""

    def __init__(
        self,
        http_client: SafeHttpClient,
        well_known_paths: list[str] | None = None,
    ) -> None:
        self.http_client = http_client
        self.well_known_paths = well_known_paths or list(WELL_KNOWN_PATHS)
        self._well_known_cache: dict[str, WellKnownFindings] = {}

    def probe_well_known(self, origin: str) -> WellKnownFindings:
        """Probe all configured well-known security/bugbounty text paths for an origin."""
        parsed = urlparse(origin)
        clean_origin = f"{parsed.scheme or 'https'}://{parsed.netloc}" if parsed.netloc else f"https://{origin.strip('/')}"
        if clean_origin in self._well_known_cache:
            return self._well_known_cache[clean_origin]

        findings = WellKnownFindings()
        for path in self.well_known_paths:
            target = urljoin(clean_origin + "/", path.lstrip("/"))
            # Check robots.txt for non-RFC9116 paths; /.well-known/security.txt is designed for bots.
            check_robots = path != "/.well-known/security.txt"
            resp = self.http_client.get(target, check_robots=check_robots)
            if not resp.ok:
                continue
            if not looks_like_security_txt(resp.text, resp.content_type):
                continue

            norm_final = normalize_url(resp.final_url) or target
            if norm_final not in findings.found_urls:
                findings.found_urls.append(norm_final)
            findings.raw_text_snippets[norm_final] = resp.text[:2000]

            if path.endswith("security.txt") and not findings.security_txt_url:
                findings.security_txt_url = norm_final
            elif "bug" in path and not findings.bugbounty_txt_url:
                findings.bugbounty_txt_url = norm_final

            parsed_fields = parse_security_txt(resp.text, source_url=norm_final)
            for key in ("contacts", "policy_urls", "acknowledgments_urls", "canonical_urls", "encryption_urls"):
                existing = getattr(findings, key)
                for item in parsed_fields[key]:
                    if item not in existing:
                        existing.append(item)
            if not findings.expires and parsed_fields["expires"]:
                findings.expires = str(parsed_fields["expires"])
            if not findings.preferred_languages and parsed_fields["preferred_languages"]:
                findings.preferred_languages = str(parsed_fields["preferred_languages"])

        self._well_known_cache[clean_origin] = findings
        return findings

    def crawl(self, url: str, *, probe_domain_well_known: bool = True) -> CrawlResult:
        """Fetch a URL, extract readable text/links/dates, and probe well-known files."""
        norm_url = normalize_url(url)
        if not norm_url:
            return CrawlResult(requested_url=url, error="Invalid HTTP(S) URL")

        resp = self.http_client.get(
            norm_url,
            check_robots=not urlparse(norm_url).path.lower().endswith("/.well-known/security.txt"),
        )
        result = CrawlResult(
            requested_url=norm_url,
            final_url=normalize_url(resp.final_url) or norm_url,
            status_code=resp.status_code,
            accessible=resp.ok,
            blocked_by_robots=resp.blocked_by_robots,
            error=resp.error,
            content_type=resp.content_type,
            redirect_chain=[normalize_url(u) or u for u in resp.redirect_chain],
            is_well_known_only=is_well_known_path(resp.final_url or norm_url),
        )

        if resp.ok:
            if "html" in resp.content_type.lower() or "<html" in resp.text[:500].lower():
                self._extract_html(resp.text, result.final_url, result)
            else:
                result.text = normalize_whitespace(resp.text[:40000])
                # Also extract plain-text URLs (e.g., inside security.txt / bugbounty.txt)
                raw_links = re.findall(r"https?://[^\s<>\"')]+", resp.text)
                result.outbound_links = dedupe_urls(raw_links)
                if result.is_well_known_only and looks_like_security_txt(resp.text, resp.content_type):
                    fields = parse_security_txt(resp.text, source_url=result.final_url)
                    wk = result.well_known
                    wk.found_urls.append(result.final_url)
                    wk.raw_text_snippets[result.final_url] = resp.text[:2000]
                    wk.contacts.extend(fields["contacts"])  # type: ignore[arg-type]
                    wk.policy_urls.extend(fields["policy_urls"])  # type: ignore[arg-type]
                    wk.acknowledgments_urls.extend(fields["acknowledgments_urls"])  # type: ignore[arg-type]
                    wk.canonical_urls.extend(fields["canonical_urls"])  # type: ignore[arg-type]
                    wk.encryption_urls.extend(fields["encryption_urls"])  # type: ignore[arg-type]
                    wk.expires = str(fields["expires"])
                    wk.preferred_languages = str(fields["preferred_languages"])
                    if result.final_url.lower().endswith("security.txt"):
                        wk.security_txt_url = result.final_url
                    elif "bug" in result.final_url.lower():
                        wk.bugbounty_txt_url = result.final_url

        parsed_final = urlparse(result.final_url or "")
        final_domain = extract_domain(result.final_url or "")
        if (
            probe_domain_well_known
            and result.final_url
            and final_domain not in SHARED_CODE_AND_CONTENT_HOSTS
            and parsed_final.scheme in ("http", "https")
            and parsed_final.netloc
        ):
            origin = f"{parsed_final.scheme}://{parsed_final.netloc}"
            wk = self.probe_well_known(origin)
            # Merge without clobbering already-parsed direct file
            for u in wk.found_urls:
                if u not in result.well_known.found_urls:
                    result.well_known.found_urls.append(u)
            result.well_known.raw_text_snippets.update(wk.raw_text_snippets)
            for attr in ("contacts", "policy_urls", "acknowledgments_urls", "canonical_urls", "encryption_urls"):
                dest = getattr(result.well_known, attr)
                for item in getattr(wk, attr):
                    if item not in dest:
                        dest.append(item)
            if not result.well_known.security_txt_url:
                result.well_known.security_txt_url = wk.security_txt_url
            if not result.well_known.bugbounty_txt_url:
                result.well_known.bugbounty_txt_url = wk.bugbounty_txt_url
            if not result.well_known.expires:
                result.well_known.expires = wk.expires
            if not result.well_known.preferred_languages:
                result.well_known.preferred_languages = wk.preferred_languages

        return result

    def _extract_html(self, html: str, base_url: str, result: CrawlResult) -> None:
        result.raw_html = html[:300000]
        soup = BeautifulSoup(html, "html.parser")
        if soup.title and soup.title.string:
            result.title = normalize_whitespace(soup.title.string)

        result.meta_dates = extract_meta_dates(soup)

        # Collect outbound links, canonicals, and embedded iframes (third-party bounty widgets)
        links: list[str] = []
        for tag in soup.find_all("a", href=True):
            href = (tag.get("href") or "").strip()
            if href.startswith("mailto:"):
                continue
            links.append(urljoin(base_url, href))
        for tag in soup.find_all("link", href=True):
            rel = " ".join(tag.get("rel") or []).lower()
            if "canonical" in rel:
                links.append(urljoin(base_url, tag["href"]))
        for iframe in soup.find_all("iframe", src=True):
            links.append(urljoin(base_url, iframe["src"]))
        result.outbound_links = dedupe_urls(links)

        # Strip non-content tags before extracting readable text
        for noisy in soup.find_all(["script", "style", "noscript", "svg"]):
            noisy.decompose()
        result.text = normalize_whitespace(soup.get_text(separator=" "))[:50000]
