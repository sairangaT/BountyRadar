"""BountyRadar — Automated Bug Bounty Program Discovery & Alert Tool."""

from __future__ import annotations

import argparse
import logging
import os
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

import yaml

from database.models import DiscoveryCandidate, ProgramRecord, utc_now_iso
from database.storage import Storage
from discovery.company_pages import CompanyPagesDiscovery
from discovery.github import GitHubDiscovery
from discovery.rss import RSSDiscovery
from discovery.search import SearchDiscovery
from engine.classifier import Classifier
from engine.crawler import Crawler
from engine.deduplication import Deduplicator, build_dedup_key
from engine.http_client import SafeHttpClient
from engine.verifier import Verifier
from notifications.telegram import TelegramNotifier

logger = logging.getLogger("bountyradar")


def load_yaml(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    return data if isinstance(data, dict) else {}


def build_program_record(
    candidate: DiscoveryCandidate,
    verification_result: Any,
    decision: Any,
) -> ProgramRecord:
    """Combine verified evidence and classification decision into a persistable record."""
    dedup_key = build_dedup_key(
        verification_result.domain,
        verification_result.program_url,
        verification_result.third_party_platform,
    )
    scope_summary = ", ".join(verification_result.scope_items[:10])
    return ProgramRecord(
        dedup_key=dedup_key,
        domain=verification_result.domain,
        company_name=verification_result.company_name,
        program_url=verification_result.program_url,
        classification=decision.classification,
        confidence=decision.confidence,
        confidence_score=decision.confidence_score,
        security_contact=verification_result.security_contact,
        scope_summary=scope_summary,
        scope_items=verification_result.scope_items,
        reward_summary=verification_result.reward_summary,
        severity_table=[asdict(r) for r in verification_result.severity_table],
        third_party_platform=verification_result.third_party_platform,
        third_party_url=verification_result.third_party_url,
        announcement_url=verification_result.announcement_url,
        evidence_launch_date=verification_result.evidence_launch_date,
        launch_date_source=verification_result.launch_date_source,
        launch_evidence_text=verification_result.launch_evidence_text,
        is_genuinely_new=verification_result.is_genuinely_new,
        newness_confidence=verification_result.newness_confidence,
        evidence_urls=verification_result.evidence_urls,
        reasons=decision.reasons,
        source=candidate.source,
        content_fingerprint=verification_result.content_fingerprint,
    )


def should_send_alert(
    record: ProgramRecord,
    *,
    is_new_record: bool,
    is_upgrade: bool,
    existing_alerted_class: str,
    alert_classifications: set[str],
    alert_on_upgrade: bool,
    alert_on_unknown_launch_date: bool,
) -> bool:
    """Decide whether a verified program warrants a Telegram alert."""
    if record.classification not in alert_classifications:
        return False

    # If the program has explicit launch-date evidence showing it is old, skip spam alerts.
    if record.evidence_launch_date and not record.is_genuinely_new and record.launch_date_source in ("page_text", "json_ld"):
        return False

    if not record.evidence_launch_date and not alert_on_unknown_launch_date:
        return False

    if is_new_record:
        return True

    if is_upgrade and alert_on_upgrade and existing_alerted_class != record.classification:
        return True

    return False


def run_pipeline(
    *,
    config_dir: Path,
    db_path: Path,
    dry_run: bool = False,
    skip_github: bool = False,
    skip_rss: bool = False,
    skip_search: bool = False,
    skip_company_pages: bool = False,
    extra_domains: list[str] | None = None,
) -> dict[str, Any]:
    """Execute one complete BountyRadar discovery, verification, persistence, and alert cycle."""
    started_at = utc_now_iso()
    sources_cfg = load_yaml(config_dir / "sources.yaml")
    keywords_cfg = load_yaml(config_dir / "keywords.yaml")
    settings = sources_cfg.get("settings", {})

    max_per_source = int(settings.get("max_items_per_source", 25))
    freshness_days = int(settings.get("freshness_window_days", 120))
    alert_classifications = set(settings.get("alert_classifications", ["Confirmed self-hosted bounty"]))
    alert_on_upgrade = bool(settings.get("alert_on_upgrade", True))
    alert_on_unknown_launch_date = bool(settings.get("alert_on_unknown_launch_date", False))

    http_client = SafeHttpClient(
        user_agent=str(settings.get("user_agent", "BountyRadar/0.1")),
        timeout_seconds=float(settings.get("request_timeout_seconds", 15)),
        max_retries=int(settings.get("max_retries", 3)),
        retry_backoff_seconds=float(settings.get("retry_backoff_seconds", 1.5)),
        per_domain_delay_seconds=float(settings.get("per_domain_delay_seconds", 1.5)),
        respect_robots_txt=bool(settings.get("respect_robots_txt", True)),
        max_response_bytes=int(settings.get("max_response_bytes", 2 * 1024 * 1024)),
    )
    crawler = Crawler(http_client, well_known_paths=sources_cfg.get("well_known_paths"))
    verifier = Verifier(keywords_cfg, freshness_window_days=freshness_days)
    classifier = Classifier(keywords_cfg)
    notifier = TelegramNotifier(dry_run=dry_run)

    candidates: list[DiscoveryCandidate] = []
    with http_client, Storage(db_path) as storage:
        deduper = Deduplicator(storage)

        if not skip_github:
            candidates.extend(
                GitHubDiscovery(http_client, sources_cfg.get("github"), keywords_cfg).discover(max_items=max_per_source)
            )
        if not skip_rss:
            candidates.extend(
                RSSDiscovery(http_client, sources_cfg.get("rss"), keywords_cfg).discover(max_items=max_per_source)
            )
        if not skip_search:
            candidates.extend(
                SearchDiscovery(http_client, sources_cfg.get("search"), keywords_cfg).discover(max_items=max_per_source)
            )
        if not skip_company_pages:
            candidates.extend(
                CompanyPagesDiscovery(crawler, sources_cfg.get("company_pages")).discover(
                    extra_domains=extra_domains,
                    max_items=max_per_source,
                )
            )

        logger.info("Total raw candidates collected: %d", len(candidates))

        verified_count = 0
        new_records = 0
        upgraded_records = 0
        alerts_sent = 0
        class_counts: dict[str, int] = {}

        for cand in candidates:
            crawl_result = crawler.crawl(cand.url, probe_domain_well_known=True)
            verification = verifier.verify(cand, crawl_result)
            decision = classifier.classify(cand, crawl_result, verification)
            record = build_program_record(cand, verification, decision)
            verified_count += 1
            class_counts[record.classification] = class_counts.get(record.classification, 0) + 1

            dedup = deduper.check(record)
            is_new = not dedup.is_duplicate
            upgraded_from = ""
            existing_alerted_class = dedup.existing.alerted_classification if dedup.existing else ""

            if is_new:
                storage.insert(record)
                new_records += 1
                logger.info(
                    "[NEW] %s | %s (%s) | %s",
                    record.domain,
                    record.classification,
                    record.confidence,
                    record.program_url,
                )
            elif dedup.is_upgrade and dedup.existing is not None:
                upgraded_from = dedup.existing.classification
                storage.update_existing(dedup.existing, record)
                upgraded_records += 1
                logger.info("[UPGRADE] %s | %s -> %s", record.domain, upgraded_from, record.classification)
            elif dedup.existing is not None:
                storage.update_existing(dedup.existing, record)
                logger.debug("[DUP] %s | %s", record.domain, dedup.reason)

            if should_send_alert(
                record,
                is_new_record=is_new,
                is_upgrade=dedup.is_upgrade,
                existing_alerted_class=existing_alerted_class,
                alert_classifications=alert_classifications,
                alert_on_upgrade=alert_on_upgrade,
                alert_on_unknown_launch_date=alert_on_unknown_launch_date,
            ):
                if notifier.send_alert(record, upgraded_from=upgraded_from):
                    alerts_sent += 1
                    if not dry_run:
                        storage.mark_alerted(record.dedup_key, record.classification)

        finished_at = utc_now_iso()
        summary = {
            "candidates_found": len(candidates),
            "verified_count": verified_count,
            "new_records": new_records,
            "upgraded_records": upgraded_records,
            "alerts_sent": alerts_sent,
            "classifications_this_run": class_counts,
            "total_db_stats": storage.stats(),
        }
        storage.record_run(
            started_at=started_at,
            finished_at=finished_at,
            candidates_found=len(candidates),
            verified_count=verified_count,
            new_records=new_records,
            upgraded_records=upgraded_records,
            alerts_sent=alerts_sent,
            dry_run=dry_run,
            summary=summary,
        )
        return summary


def load_domains_file(path: Path) -> list[str]:
    domains: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        cleaned = line.strip()
        if cleaned and not cleaned.startswith("#"):
            domains.append(cleaned)
    return domains


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="BountyRadar — discover and verify newly launched self-hosted bug bounty programs."
    )
    parser.add_argument("--config-dir", type=Path, default=Path("config"), help="Path to YAML config directory.")
    parser.add_argument(
        "--db-path",
        type=Path,
        default=Path(os.getenv("BOUNTYRADAR_DB_PATH", "data/bountyradar.db")),
        help="Path to SQLite database file.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=os.getenv("DRY_RUN", "").lower() in ("1", "true", "yes"),
        help="Log alerts without sending Telegram messages or marking alerted_at.",
    )
    parser.add_argument("--skip-github", action="store_true", help="Skip GitHub API discovery.")
    parser.add_argument("--skip-rss", action="store_true", help="Skip RSS/Atom discovery.")
    parser.add_argument("--skip-search", action="store_true", help="Skip permitted search API discovery.")
    parser.add_argument("--skip-company-pages", action="store_true", help="Skip seed company page probing.")
    parser.add_argument("--domains-file", type=Path, default=None, help="Optional newline-separated file of domains to probe.")
    parser.add_argument(
        "--log-level",
        default=os.getenv("LOG_LEVEL", "INFO"),
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging verbosity.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    extra_domains = load_domains_file(args.domains_file) if args.domains_file else None
    summary = run_pipeline(
        config_dir=args.config_dir,
        db_path=args.db_path,
        dry_run=args.dry_run,
        skip_github=args.skip_github,
        skip_rss=args.skip_rss,
        skip_search=args.skip_search,
        skip_company_pages=args.skip_company_pages,
        extra_domains=extra_domains,
    )
    logger.info("BountyRadar run complete: %s", summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
