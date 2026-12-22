"""Duplicate detection logic backed by SQLite storage."""

from __future__ import annotations

from dataclasses import dataclass

from database.models import CLASSIFICATION_RANK, Classification, ProgramRecord
from database.storage import Storage
from engine.normalizer import SHARED_CODE_AND_CONTENT_HOSTS, extract_domain, normalize_url


def build_dedup_key(domain: str, program_url: str, third_party_platform: str = "") -> str:
    """Create a canonical deduplication key.

    Self-hosted programs are keyed by normalized root domain so discovering both
    `example.com/security.txt` and `example.com/bug-bounty` updates one record
    instead of triggering duplicate alerts.
    Third-party hosted and shared-host repository URLs include the full normalized
    URL so different organizations/repos never collide.
    """
    root = extract_domain(domain or program_url)
    if third_party_platform:
        norm = normalize_url(program_url)
        return f"3p:{third_party_platform.lower()}:{norm}"
    if root in SHARED_CODE_AND_CONTENT_HOSTS:
        return f"shared:{normalize_url(program_url)}"
    return f"self:{root}" if root else f"url:{normalize_url(program_url)}"


@dataclass
class DedupDecision:
    """Decision on whether a verified ProgramRecord is new, upgraded, or duplicate."""

    is_duplicate: bool
    is_upgrade: bool
    existing: ProgramRecord | None
    reason: str


class Deduplicator:
    """Checks candidate ProgramRecords against persisted SQLite state."""

    def __init__(self, storage: Storage) -> None:
        self.storage = storage

    def check(self, record: ProgramRecord) -> DedupDecision:
        """Determine whether the record already exists by dedup_key, program_url, or fingerprint."""
        existing = self.storage.get_by_dedup_key(record.dedup_key)
        if existing is None and record.program_url:
            existing = self.storage.get_by_url(record.program_url)
        if existing is None and record.content_fingerprint and record.classification != Classification.FALSE_POSITIVE.value:
            existing = self.storage.get_by_fingerprint(record.content_fingerprint)

        if existing is None:
            return DedupDecision(
                is_duplicate=False,
                is_upgrade=False,
                existing=None,
                reason="New program not previously recorded.",
            )

        old_rank = CLASSIFICATION_RANK.get(existing.classification, 0)
        new_rank = CLASSIFICATION_RANK.get(record.classification, 0)
        if new_rank > old_rank:
            return DedupDecision(
                is_duplicate=True,
                is_upgrade=True,
                existing=existing,
                reason=f"Classification upgraded: {existing.classification} -> {record.classification}",
            )

        return DedupDecision(
            is_duplicate=True,
            is_upgrade=False,
            existing=existing,
            reason=f"Duplicate of existing record #{existing.id} ({existing.classification}).",
        )
