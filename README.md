# BountyRadar

Free-first automated **Bug Bounty Program Discovery & Alert Tool** focused on finding genuinely new **self-hosted bug bounty programs** published directly on company websites and notifying via Telegram.

## What It Does

1. **Discovers** leads from:
   - Official GitHub REST API (new repositories & issues)
   - Public RSS/Atom feeds (security blogs & community announcements)
   - Permitted Search APIs (optional: Brave Search, Serper, Google CSE, or self-hosted SearXNG — **no SERP scraping**)
   - Direct company domains (`seed_domains` or `--domains-file`)
2. **Probes well-known files** passively on discovered domains:
   - `/.well-known/security.txt`
   - `/.well-known/bugbounty.txt`
   - `/security.txt`
   - `/bugbounty.txt`
   - `/bug-bounty.txt`
   - `/security/bug-bounty.txt`
   - Follows RFC 9116 `Policy:` URLs when present.
3. **Verifies** evidence (no invented rewards or launch dates):
   - Accessibility, `robots.txt` compliance, safe public URL/SSRF checks
   - Concrete reward amounts & severity tables
   - Active reporting channels / closed-program detection
   - Third-party platform detection (HackerOne, Bugcrowd, Intigriti, YesWeHack, Open Bug Bounty, Immunefi, etc.)
   - Launch date evidence separated from search indexing dates
4. **Classifies** every result into one of five tiers:
   - `Confirmed self-hosted bounty`
   - `Self-hosted VDP`
   - `Third-party hosted`
   - `Potential new program`
   - `False positive`
5. **Deduplicates & persists** in SQLite (`data/bountyradar.db`) so duplicate alerts are prevented across GitHub Actions runs.
6. **Alerts** via Telegram Bot API only for newly verified discoveries (and optional upgrades such as `Self-hosted VDP` → `Confirmed self-hosted bounty`).

## Quick Start (Local)

```bash
python -m venv .venv
source .venv/bin/activate  # On Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Run tests
pytest -q
# (or without pytest: python -m unittest discover -s tests -v)

# Dry-run without sending Telegram messages
python main.py --dry-run --db-path data/local_test.db
```

### Optional Environment Variables

| Variable | Required? | Purpose |
| --- | --- | --- |
| `TELEGRAM_BOT_TOKEN` | For live alerts | Bot token from @BotFather |
| `TELEGRAM_CHAT_ID` | For live alerts | Destination Telegram chat/channel ID |
| `GITHUB_TOKEN` | Optional | Higher GitHub API rate limits (auto-provided in Actions) |
| `BRAVE_SEARCH_API_KEY` | Optional | Enables Brave Search API discovery |
| `SERPER_API_KEY` | Optional | Enables Serper Google Search JSON API |
| `GOOGLE_CSE_API_KEY` + `GOOGLE_CSE_CX` | Optional | Enables Google Custom Search JSON API |
| `SEARXNG_BASE_URL` | Optional | Enables self-hosted SearXNG JSON API |
| `BOUNTYRADAR_DB_PATH` | Optional | Custom SQLite DB path (default `data/bountyradar.db`) |

Never commit `.env` files or API keys to the repository.

## GitHub Actions Setup (`$0/month`)

1. Push this project to `https://github.com/sairangaT/BountyRadar`.
2. In **Settings → Secrets and variables → Actions**, add:
   - `TELEGRAM_BOT_TOKEN`
   - `TELEGRAM_CHAT_ID`
   - Optionally `BRAVE_SEARCH_API_KEY` / `SERPER_API_KEY` / `GOOGLE_CSE_API_KEY` + `GOOGLE_CSE_CX`.
3. Under **Settings → Actions → General → Workflow permissions**, ensure **Read and write permissions** is enabled so `.github/workflows/radar.yml` can commit updated `data/bountyradar.db` state.
4. Trigger **Actions → BountyRadar → Run workflow** (try `dry_run: true` first).
5. The workflow runs automatically every 12 hours (`0 0,12 * * *` UTC ≈ 5:30 AM & 5:30 PM IST).

## Project Structure

```text
BountyRadar/
├── .github/workflows/radar.yml
├── config/
│   ├── sources.yaml
│   └── keywords.yaml
├── discovery/
│   ├── github.py
│   ├── rss.py
│   ├── search.py
│   └── company_pages.py
├── engine/
│   ├── http_client.py
│   ├── crawler.py
│   ├── normalizer.py
│   ├── verifier.py
│   ├── classifier.py
│   └── deduplication.py
├── notifications/
│   └── telegram.py
├── database/
│   ├── models.py
│   └── storage.py
├── tests/
├── main.py
├── requirements.txt
└── README.md
```

## Safety & Ethics

- Passive HTTP fetching of public pages and official APIs only — **no vulnerability exploitation, fuzzing, or intrusive scanning**.
- Respects `robots.txt`, rate limits, API terms, and response-size caps.
- Blocks loopback, private, and cloud-metadata IP targets in the HTTP client.
- `security.txt` alone is never treated as proof of a paid bug bounty.
