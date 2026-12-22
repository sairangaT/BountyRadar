"""URL, domain, text, date, and content-fingerprint normalization helpers."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

TRACKING_PARAMS = {
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "utm_id",
    "ref",
    "ref_src",
    "fbclid",
    "gclid",
    "mc_cid",
    "mc_eid",
    "source",
}

WELL_KNOWN_PATHS = (
    "/.well-known/security.txt",
    "/.well-known/bugbounty.txt",
    "/security.txt",
    "/bugbounty.txt",
    "/bug-bounty.txt",
    "/security/bug-bounty.txt",
)

# Common two-level public suffixes so root-domain derivation stays accurate without
# requiring an external PSL dependency.
MULTI_PART_TLDS = {
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "co.in",
    "net.in",
    "org.in",
    "co.jp",
    "ne.jp",
    "or.jp",
    "com.au",
    "net.au",
    "org.au",
    "com.br",
    "com.mx",
    "com.sg",
    "co.nz",
    "co.za",
    "co.kr",
    "co.il",
    "com.tr",
    "com.cn",
    "com.tw",
    "com.hk",
    # Multi-tenant hosting suffixes where each subdomain is an independent site
    "github.io",
    "gitlab.io",
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "herokuapp.com",
    "fly.dev",
    "onrender.com",
    "blogspot.com",
    "wordpress.com",
    "substack.com",
    "notion.site",
    "webflow.io",
    "readthedocs.io",
}

SHARED_CODE_AND_CONTENT_HOSTS = {
    "github.com",
    "gist.github.com",
    "gitlab.com",
    "bitbucket.org",
    "medium.com",
    "dev.to",
    "reddit.com",
    "news.ycombinator.com",
    "substack.com",
}

MONTH_NAMES = (
    "january|february|march|april|may|june|july|august|september|october|november|december|"
    "jan|feb|mar|apr|jun|jul|aug|sep|sept|oct|nov|dec"
)

DATE_PATTERNS = [
    # ISO 8601: 2026-11-15 or 2026-11-15T10:30:00Z
    re.compile(r"\b(20\d{2}-\d{2}-\d{2})(?:[T\s]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?)?\b"),
    # Slash format: 2026/11/15
    re.compile(r"\b(20\d{2}/\d{1,2}/\d{1,2})\b"),
    # Month DD, YYYY
    re.compile(rf"\b((?:{MONTH_NAMES})\.?\s+\d{{1,2}},?\s+20\d{{2}})\b", re.IGNORECASE),
    # DD Month YYYY
    re.compile(rf"\b(\d{{1,2}}\s+(?:{MONTH_NAMES})\.?,?\s+20\d{{2}})\b", re.IGNORECASE),
]


def normalize_url(url: str, base_url: str = "") -> str:
    """Normalize HTTP(S) URLs for consistent crawling and deduplication."""
    raw = (url or "").strip()
    if not raw:
        return ""
    if base_url:
        raw = urljoin(base_url, raw)
    elif "://" in raw:
        pass
    elif re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:(?!\d+(?:/|$|\?))", raw):
        # Preserve explicit non-HTTP schemes (e.g., javascript:, data:, mailto:) so they are rejected
        pass
    else:
        raw = f"https://{raw}"

    parsed = urlparse(raw)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return ""
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return ""

    # Strip default ports (and safely ignore malformed ports)
    try:
        port = parsed.port
    except ValueError:
        return ""
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    netloc = f"{host}:{port}" if port else host

    # Collapse duplicate slashes and trim trailing slash (except root)
    path = re.sub(r"/{2,}", "/", parsed.path or "/")
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")

    # Drop tracking query parameters and sort the rest deterministically
    query_items = [
        (k, v)
        for k, v in parse_qsl(parsed.query, keep_blank_values=False)
        if k.lower() not in TRACKING_PARAMS
    ]
    query_items.sort()
    query = urlencode(query_items)

    return urlunparse((scheme, netloc, path, "", query, ""))


def extract_hostname(url_or_domain: str) -> str:
    """Return lowercase hostname without leading 'www.'."""
    raw = (url_or_domain or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = f"https://{raw}"
    host = (urlparse(raw).hostname or "").lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    return host


def extract_domain(url_or_domain: str) -> str:
    """Derive normalized registrable-like root domain (e.g., sub.example.com -> example.com)."""
    host = extract_hostname(url_or_domain)
    if not host:
        return ""
    # Preserve bare IPv4 / IPv6 literals as-is
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host) or ":" in host:
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def is_well_known_path(url: str) -> bool:
    """Return True if the URL path matches one of the monitored security/bounty text files."""
    parsed = urlparse(url or "")
    path = (parsed.path or "").lower().rstrip("/")
    return path in WELL_KNOWN_PATHS


def infer_company_name(domain: str, title: str = "") -> str:
    """Infer a readable company name without inventing unsupported claims."""
    cleaned_title = re.sub(r"\s+", " ", (title or "")).strip()
    if cleaned_title:
        # Take left/right segment around common separators when short & brand-like
        for sep in (" | ", " - ", " — ", " – ", " · "):
            if sep in cleaned_title:
                segments = [s.strip() for s in cleaned_title.split(sep) if s.strip()]
                if segments:
                    # Prefer segment not consisting solely of generic policy labels
                    generic = {
                        "security",
                        "bug bounty",
                        "bug bounty program",
                        "vulnerability disclosure",
                        "responsible disclosure",
                        "security policy",
                        "trust center",
                    }
                    non_generic = [s for s in segments if s.lower() not in generic]
                    if non_generic:
                        candidate = non_generic[-1] if segments[0].lower() in generic else non_generic[0]
                        if 2 <= len(candidate) <= 60:
                            return candidate
    root = extract_domain(domain)
    if not root:
        return ""
    label = root.split(".")[0]
    return label.replace("-", " ").replace("_", " ").title()


def dedupe_urls(urls: list[str]) -> list[str]:
    """Deduplicate URLs while preserving order."""
    seen: set[str] = set()
    result: list[str] = []
    for raw in urls:
        norm = normalize_url(raw)
        if not norm:
            continue
        if norm not in seen:
            seen.add(norm)
            result.append(norm)
    return result


def parse_date_to_iso(raw_value: str) -> str:
    """Parse common date formats into YYYY-MM-DD (UTC), returning '' on failure."""
    value = (raw_value or "").strip()
    if not value:
        return ""

    # Try ISO directly first
    iso_candidate = value.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).date().isoformat()
    except ValueError:
        pass

    # RFC 2822 / email style dates (common in RSS)
    try:
        from email.utils import parsedate_to_datetime

        dt = parsedate_to_datetime(value)
        if dt is not None:
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).date().isoformat()
    except (TypeError, ValueError):
        pass

    formats = (
        "%Y-%m-%d",
        "%Y/%m/%d",
        "%B %d, %Y",
        "%B %d %Y",
        "%b %d, %Y",
        "%b %d %Y",
        "%b. %d, %Y",
        "%d %B %Y",
        "%d %b %Y",
        "%d %b. %Y",
        "%d %B, %Y",
        "%d %b, %Y",
    )
    cleaned = re.sub(r"\s+", " ", value).strip().rstrip(".")
    # Normalize "Sept" to "Sep" for strptime
    cleaned = re.sub(r"\bSept\.?\b", "Sep", cleaned, flags=re.IGNORECASE)
    for fmt in formats:
        try:
            dt = datetime.strptime(cleaned, fmt)
            return dt.date().isoformat()
        except ValueError:
            continue

    # Fall back to regex extraction inside a longer string
    for pattern in DATE_PATTERNS:
        match = pattern.search(value)
        if match and match.group(1) != value:
            parsed = parse_date_to_iso(match.group(1))
            if parsed:
                return parsed
    return ""


def normalize_whitespace(text: str) -> str:
    """Collapse repeated whitespace cleanly."""
    return re.sub(r"\s+", " ", (text or "")).strip()


def compute_content_fingerprint(domain: str, text: str, reward_summary: str = "") -> str:
    """Compute a stable SHA-256 fingerprint for deduplication across mirrors/paths."""
    normalized = normalize_whitespace(text).lower()[:4000]
    payload = f"{extract_domain(domain)}|{reward_summary.strip().lower()}|{normalized}"
    return hashlib.sha256(payload.encode("utf-8", errors="ignore")).hexdigest()
