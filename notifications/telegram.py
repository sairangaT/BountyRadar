"""Telegram Bot API notifier for newly verified BountyRadar discoveries."""

from __future__ import annotations

import html
import logging
import os

import httpx

from database.models import ProgramRecord

logger = logging.getLogger(__name__)

TELEGRAM_MAX_LEN = 4096


def format_program_alert(record: ProgramRecord, *, upgraded_from: str = "") -> str:
    """Format a safe HTML Telegram alert message with verified program details."""
    header = "🚀 <b>BountyRadar — New Verified Program</b>"
    if upgraded_from:
        header = "⬆️ <b>BountyRadar — Program Upgraded</b>"

    lines = [
        header,
        "",
        f"<b>Company:</b> {html.escape(record.company_name or record.domain)}",
        f"<b>Domain:</b> <code>{html.escape(record.domain)}</code>",
        f"<b>Classification:</b> {html.escape(record.classification)} ({html.escape(record.confidence)} confidence)",
    ]
    if upgraded_from:
        lines.append(f"<b>Previous Status:</b> {html.escape(upgraded_from)}")

    lines.append(f"<b>Program URL:</b> {html.escape(record.program_url)}")

    if record.third_party_platform:
        lines.append(f"<b>Platform:</b> {html.escape(record.third_party_platform)}")

    reward_text = record.reward_summary or "Not verified / unspecified"
    lines.append(f"<b>Rewards:</b> {html.escape(reward_text)}")

    if record.security_contact:
        lines.append(f"<b>Contact:</b> {html.escape(record.security_contact)}")

    if record.scope_items:
        scope_preview = ", ".join(record.scope_items[:6])
        if len(record.scope_items) > 6:
            scope_preview += f" (+{len(record.scope_items) - 6} more)"
        lines.append(f"<b>Scope:</b> <code>{html.escape(scope_preview)}</code>")

    if record.evidence_launch_date:
        newness_label = "Recent" if record.is_genuinely_new else "Older / outside window"
        lines.append(
            f"<b>Launch Evidence:</b> {html.escape(record.evidence_launch_date)} "
            f"({html.escape(record.launch_date_source)}; {newness_label})"
        )
    else:
        lines.append("<b>Launch Evidence:</b> Unknown (first discovered today; not assumed newly launched)")

    if record.announcement_url and record.announcement_url != record.program_url:
        lines.append(f"<b>Announcement:</b> {html.escape(record.announcement_url)}")

    if record.evidence_urls:
        lines.append("<b>Evidence URLs:</b>")
        for url in record.evidence_urls[:4]:
            lines.append(f"• {html.escape(url)}")

    lines.append(f"<b>Source:</b> {html.escape(record.source or 'unknown')}")

    message = "\n".join(lines)
    if len(message) > TELEGRAM_MAX_LEN:
        message = message[: TELEGRAM_MAX_LEN - 20].rstrip() + "\n… (truncated)"
    return message


class TelegramNotifier:
    """Sends HTML-formatted notifications through the Telegram Bot API."""

    def __init__(
        self,
        bot_token: str | None = None,
        chat_id: str | None = None,
        *,
        dry_run: bool = False,
        timeout_seconds: float = 15.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.bot_token = (bot_token if bot_token is not None else os.getenv("TELEGRAM_BOT_TOKEN", "")).strip()
        self.chat_id = (chat_id if chat_id is not None else os.getenv("TELEGRAM_CHAT_ID", "")).strip()
        self.dry_run = dry_run
        self.timeout_seconds = timeout_seconds
        self._transport = transport

    @property
    def is_configured(self) -> bool:
        return bool(self.bot_token and self.chat_id)

    def send_alert(self, record: ProgramRecord, *, upgraded_from: str = "") -> bool:
        """Send a single program alert. Returns True if sent (or printed in dry-run)."""
        text = format_program_alert(record, upgraded_from=upgraded_from)

        if self.dry_run:
            logger.info("[DRY RUN] Telegram alert for %s:\n%s", record.domain, text)
            return True

        if not self.is_configured:
            logger.warning(
                "Telegram credentials missing (set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID). "
                "Alert for %s was not sent.",
                record.domain,
            )
            return False

        endpoint = f"https://api.telegram.org/bot{self.bot_token}/sendMessage"
        payload = {
            "chat_id": self.chat_id,
            "text": text,
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        try:
            with httpx.Client(timeout=self.timeout_seconds, transport=self._transport) as client:
                resp = client.post(endpoint, json=payload)
            if resp.status_code == 200:
                data = resp.json()
                if data.get("ok"):
                    logger.info("Sent Telegram alert for %s", record.domain)
                    return True
                logger.warning("Telegram API returned ok=false for %s", record.domain)
                return False
            # Never log endpoint (contains bot token!)
            logger.warning("Telegram API HTTP %d for %s", resp.status_code, record.domain)
            return False
        except httpx.HTTPError as exc:
            # Sanitize error message so token never leaks into logs
            err_msg = str(exc).replace(self.bot_token, "***REDACTED***") if self.bot_token else str(exc)
            logger.warning("Failed sending Telegram alert for %s: %s", record.domain, err_msg)
            return False
