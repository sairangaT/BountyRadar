"""Safe, rate-limited HTTP client with retries, robots.txt compliance, and SSRF protection."""

from __future__ import annotations

import ipaddress
import logging
import socket
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse
from urllib.robotparser import RobotFileParser

import httpx

logger = logging.getLogger(__name__)

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
}


def is_safe_public_url(url: str, resolve_dns: bool = False) -> tuple[bool, str]:
    """Validate that a URL uses HTTP(S) and does not point to local/private addresses."""
    parsed = urlparse((url or "").strip())
    if parsed.scheme.lower() not in ("http", "https"):
        return False, f"disallowed scheme: {parsed.scheme or 'none'}"
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return False, "missing hostname"
    if host in BLOCKED_HOSTNAMES or host.endswith(".local") or host.endswith(".internal"):
        return False, f"blocked local hostname: {host}"

    try:
        ip = ipaddress.ip_address(host)
        if _is_non_public_ip(ip):
            return False, f"blocked non-public IP: {host}"
        return True, ""
    except ValueError:
        pass

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
            for info in infos:
                addr = info[4][0]
                ip = ipaddress.ip_address(addr)
                if _is_non_public_ip(ip):
                    return False, f"hostname resolved to non-public IP: {addr}"
        except socket.gaierror:
            # Let the HTTP layer handle DNS errors cleanly during fetch
            pass
    return True, ""


def _is_non_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


@dataclass
class HttpResponseData:
    """Normalized HTTP response payload returned by SafeHttpClient."""

    requested_url: str
    final_url: str
    status_code: int
    text: str = ""
    content_type: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    redirect_chain: list[str] = field(default_factory=list)
    blocked_by_robots: bool = False
    error: str = ""

    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 300 and not self.error and not self.blocked_by_robots


class SafeHttpClient:
    """Polite synchronous HTTP client for passive public page & API fetching."""

    def __init__(
        self,
        user_agent: str = "BountyRadar/0.1 (+https://github.com/sairangaT/BountyRadar)",
        timeout_seconds: float = 15.0,
        max_retries: int = 3,
        retry_backoff_seconds: float = 1.5,
        per_domain_delay_seconds: float = 1.5,
        respect_robots_txt: bool = True,
        max_response_bytes: int = 2 * 1024 * 1024,
        resolve_dns_safety: bool = True,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.user_agent = user_agent
        self.timeout_seconds = timeout_seconds
        self.max_retries = max(1, max_retries)
        self.retry_backoff_seconds = retry_backoff_seconds
        self.per_domain_delay_seconds = max(0.0, per_domain_delay_seconds)
        self.respect_robots_txt = respect_robots_txt
        self.max_response_bytes = max_response_bytes
        self.resolve_dns_safety = resolve_dns_safety
        self._last_request_by_host: dict[str, float] = {}
        self._robots_cache: dict[str, RobotFileParser | None] = {}
        self._client = httpx.Client(
            headers={"User-Agent": self.user_agent},
            timeout=self.timeout_seconds,
            follow_redirects=False,
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> SafeHttpClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _rate_limit(self, host: str) -> None:
        if self.per_domain_delay_seconds <= 0:
            return
        now = time.monotonic()
        last = self._last_request_by_host.get(host)
        if last is not None:
            wait = self.per_domain_delay_seconds - (now - last)
            if wait > 0:
                time.sleep(wait)
        self._last_request_by_host[host] = time.monotonic()

    def _can_fetch_robots(self, url: str) -> bool:
        if not self.respect_robots_txt:
            return True
        parsed = urlparse(url)
        # RFC 9116 /.well-known/security.txt is explicitly intended for automated retrieval;
        # still check robots.txt for general HTML pages and other paths.
        origin = f"{parsed.scheme}://{parsed.netloc}"
        if origin not in self._robots_cache:
            robots_url = f"{origin}/robots.txt"
            parser = RobotFileParser()
            parser.set_url(robots_url)
            try:
                host = (parsed.hostname or "").lower()
                self._rate_limit(host)
                resp = self._client.get(robots_url, timeout=min(self.timeout_seconds, 8.0))
                if resp.status_code == 200 and "text" in resp.headers.get("content-type", "text/plain").lower():
                    parser.parse(resp.text.splitlines())
                    self._robots_cache[origin] = parser
                elif resp.status_code in (401, 403):
                    # Treat explicit access denial on robots.txt conservatively as disallow
                    parser.disallow_all = True
                    self._robots_cache[origin] = parser
                else:
                    self._robots_cache[origin] = None
            except httpx.HTTPError:
                self._robots_cache[origin] = None
        rp = self._robots_cache[origin]
        if rp is None:
            return True
        return rp.can_fetch(self.user_agent, url)

    def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, str | int] | None = None,
        check_robots: bool = True,
        max_redirects: int = 5,
    ) -> HttpResponseData:
        """Fetch a URL with SSRF checks, robots.txt compliance, retries, and safe redirects."""
        current_url = url
        redirect_chain: list[str] = []
        current_params = params

        for _ in range(max_redirects + 1):
            safe, reason = is_safe_public_url(current_url, resolve_dns=self.resolve_dns_safety)
            if not safe:
                logger.debug("Skipping unsafe URL %s: %s", current_url, reason)
                return HttpResponseData(
                    requested_url=url,
                    final_url=current_url,
                    status_code=0,
                    redirect_chain=redirect_chain,
                    error=f"Unsafe URL blocked: {reason}",
                )

            if check_robots and not self._can_fetch_robots(current_url):
                logger.info("Blocked by robots.txt: %s", current_url)
                return HttpResponseData(
                    requested_url=url,
                    final_url=current_url,
                    status_code=0,
                    redirect_chain=redirect_chain,
                    blocked_by_robots=True,
                    error="Disallowed by robots.txt",
                )

            host = (urlparse(current_url).hostname or "").lower()
            response = self._request_with_retries(current_url, headers=headers, params=current_params)
            current_params = None  # Only pass query params on the initial request

            if isinstance(response, str):
                return HttpResponseData(
                    requested_url=url,
                    final_url=current_url,
                    status_code=0,
                    redirect_chain=redirect_chain,
                    error=response,
                )

            if response.status_code in (301, 302, 303, 307, 308):
                location = response.headers.get("location", "")
                if not location:
                    return HttpResponseData(
                        requested_url=url,
                        final_url=current_url,
                        status_code=response.status_code,
                        headers={k.lower(): v for k, v in response.headers.items()},
                        redirect_chain=redirect_chain,
                        error="Redirect without Location header",
                    )
                next_url = urljoin(current_url, location)
                redirect_chain.append(current_url)
                current_url = next_url
                continue

            content_bytes = response.content[: self.max_response_bytes]
            encoding = response.encoding or "utf-8"
            try:
                text = content_bytes.decode(encoding, errors="replace")
            except LookupError:
                text = content_bytes.decode("utf-8", errors="replace")

            return HttpResponseData(
                requested_url=url,
                final_url=current_url,
                status_code=response.status_code,
                text=text,
                content_type=response.headers.get("content-type", ""),
                headers={k.lower(): v for k, v in response.headers.items()},
                redirect_chain=redirect_chain,
            )

        return HttpResponseData(
            requested_url=url,
            final_url=current_url,
            status_code=0,
            redirect_chain=redirect_chain,
            error=f"Exceeded max redirects ({max_redirects})",
        )

    def _request_with_retries(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, str | int] | None = None,
    ) -> httpx.Response | str:
        host = (urlparse(url).hostname or "").lower()
        last_err = ""
        for attempt in range(1, self.max_retries + 1):
            self._rate_limit(host)
            try:
                resp = self._client.get(url, headers=headers, params=params)
                if resp.status_code in (429, 500, 502, 503, 504) and attempt < self.max_retries:
                    retry_after = resp.headers.get("retry-after")
                    if retry_after and retry_after.isdigit():
                        sleep_s = min(float(retry_after), 15.0)
                    else:
                        sleep_s = self.retry_backoff_seconds * (2 ** (attempt - 1))
                    logger.debug(
                        "HTTP %s for %s (attempt %d/%d), retrying in %.1fs",
                        resp.status_code,
                        url,
                        attempt,
                        self.max_retries,
                        sleep_s,
                    )
                    time.sleep(sleep_s)
                    continue
                return resp
            except (httpx.TimeoutException, httpx.ConnectError, httpx.ReadError, httpx.RemoteProtocolError) as exc:
                last_err = str(exc)
                if attempt < self.max_retries:
                    time.sleep(self.retry_backoff_seconds * (2 ** (attempt - 1)))
                    continue
            except httpx.HTTPError as exc:
                return f"HTTP error: {exc}"
        return f"Request failed after {self.max_retries} attempts: {last_err}"
