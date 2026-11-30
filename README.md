# Cybersecurity Vulnerability Intelligence Platform

Automated, de-duplicated CVE intelligence built with Python and GitHub Actions.

Every day at **09:00 Asia/Amman** the workflow collects new and updated vulnerabilities from authoritative sources, merges everything it learns about each CVE into **one record**, flags CVEs that several independent sources are talking about, updates the database and reports in this repository, commits them, and then emails a summary. Monthly archives (Markdown and CSV) are kept for every calendar month.

- **Daily CVE tables (view on GitHub, no download):** [`reports/daily-cves/`](reports/daily-cves/README.md), with one table per NVD publication day
- **Dashboard:** [`reports/dashboard.md`](reports/dashboard.md) (complete table as a download: [`reports/dashboard.csv`](reports/dashboard.csv))
- **Monthly archives:** [`reports/monthly/README.md`](reports/monthly/README.md), for example `reports/2026/11-November/`
- **Master database:** [`data/master-cves.json`](data/master-cves.json)

---

## Contents

1. [How it works](#how-it-works)
2. [Data sources](#data-sources)
3. [Deduplication and correlation rules](#deduplication-and-correlation-rules)
4. [Repository layout](#repository-layout)
5. [Setup](#setup) (secrets, permissions, first run)
6. [Running manually](#running-manually)
7. [Reports and emails](#reports-and-emails)
8. [Adding a new source](#adding-a-new-source)
9. [Troubleshooting](#troubleshooting)
10. [Known limitations](#known-limitations)

---

## How it works

```
 sources (config/sources.yaml)
   │  NVD · CISA KEV · CISA advisories · GitHub Advisories · Microsoft MSRC · ZDI
   │  Exploit-DB · Metasploit · Nuclei · news RSS · Hacker News · EPSS · CWE
   ▼
 collectors ──► Evidence items ("source S says X about identifier Y")
   ▼
 correlation engine  (src/processing/correlate.py — the only code that writes records)
   • CVE id = primary key, GHSA ids = aliases       • merge, never duplicate
   • URL canonicalisation + syndication detection   • independent-source counting
   • unverified disclosures kept separately          • change tracking
   ▼
 database (data/)  ──►  reports (reports/)  ──►  validation  ──►  git commit/push  ──►  email
```

Each run goes through these stages: `load-database → collect → correlate → enrich → report → save-database → validate → git-commit → email`. If a stage fails, the failure email names it.

## Data sources

| Source | What it adds | Access | Key needed? |
|---|---|---|---|
| **NIST NVD CVE API 2.0** (primary) | Official CVE record: description, dates, CVSS v4.0/3.x/2.0, CWE, affected CPEs and versions, references, NVD status | Official REST API with pagination | Optional `NVD_API_KEY` (free; raises the rate limit 10×) |
| **CISA KEV catalog** | Confirmed active exploitation, date added, due date, ransomware use | Official JSON feed | No |
| **CISA advisories** | Government advisories mentioning CVEs | RSS | No |
| **FIRST EPSS** | Exploit probability and percentile | Bulk CSV, falling back to the API | No |
| **MITRE CWE** | Weakness names | Official CSV | No |
| **GitHub Advisory Database** (reviewed only) | Open-source advisories, affected packages, fixed versions, GHSA↔CVE aliases, advisories without a CVE | REST API | Uses the workflow's automatic `GITHUB_TOKEN` |
| **Microsoft MSRC CVRF API** | Vendor advisories, "Exploited / Publicly disclosed" flags (zero-day indicators) | Official API | No |
| **Trend Micro ZDI** | Published research advisories | RSS | No |
| **Exploit-DB** | Public exploits (with publication date) | Official CSV index on GitLab | No |
| **Metasploit Framework** | Weaponised exploit modules | Module metadata JSON | No |
| **ProjectDiscovery Nuclei templates** | PoC / detection templates | `cves.json` index | No |
| **The Hacker News, BleepingComputer, SecurityWeek, Dark Reading, Krebs on Security, SANS ISC** | News coverage, zero-day and exploitation reports | RSS (+ article fetch when the summary has no CVE id) | No |
| **Hacker News (Y Combinator)** | Community discussion (date-range search, so it also works for backfills) | Algolia HN API | No |
| Reddit r/netsec | Community discussion | RSS (**disabled by default**: Reddit often blocks datacenter IPs) | No |

Unofficial or paid sources (VulnCheck KEV, Shodan, commercial threat-intel feeds) are **not** included. They can be added as plugins (see [Adding a new source](#adding-a-new-source)). The only API key that improves this system is the free NVD key.

## Deduplication and correlation rules

- **One record per CVE.** The CVE id is the primary key. Every collector produces *evidence*, and the correlation engine merges it into the existing record. Nothing else writes records. `Database.add()` refuses a second record with the same id, and validation fails the run (before any commit) if a CVE appears twice anywhere.
- **NVD is authoritative** for description, dates, CVSS, CWE and CPE data. If NVD has not scored a CVE yet, a *reviewed* GitHub advisory score is shown, labelled with its source. Nothing else is filled in, and missing values show **"Not available"**.
- **Independent sources are counted per organisation, not per URL.** Two CISA feeds count once. A site's mirror domains (for example `feeds.feedburner.com` → `thehackernews.com`) fold into one organisation (`correlation.mirror_domains`).
- **Duplicate articles** (same canonical URL after removing tracking parameters, `www`, AMP and fragments) are stored once.
- **Syndicated or republished stories:** when two outlets publish articles whose titles are near-identical (Jaccard ≥ `title_similarity_threshold`), the earliest copy is kept as the original. Later copies are kept as links but marked `syndicated_of` and are **not** counted as independent sources.
- **ATTENTION – Multiple Sources** is set when the independent source count is ≥ `attention_threshold` (default **3**: NVD plus two other organisations). The flag lists the count and links for every source.
- **No CVE id?** The item goes to `data/unverified.json` and the *Unverified disclosures* report section, keyed by a validated identifier:
  - `GHSA-…`: a reviewed advisory without a CVE. It merges automatically into the CVE record when GitHub later links a CVE (alias).
  - `CVE-…` ids seen in news or exploit feeds that NVD doesn't know yet. These are promoted into the main table, with all their evidence, when NVD publishes the CVE.
  - `NEWS-…`: zero-day or exploitation news with no identifier, grouped by story. These are **never** fuzzy-merged into a confirmed CVE, and they expire from the report after 30 days without activity.
- **Older CVEs** (published before `tracking_start`) are only added when they show strong new activity within the run window: added to CISA KEV, vendor-confirmed exploitation, or a newly published Exploit-DB exploit. The record shows why it was adopted.
- **Rejected CVEs** are never added. If a tracked CVE is later rejected, it stays in the database marked as rejected and is excluded from reports.

## Repository layout

```
cybersecurity-intelligence/
├── README.md
├── requirements.txt
├── .env.example
├── config/
│   ├── settings.yaml          # schedule, thresholds, windows, report options
│   └── sources.yaml           # source registry (enable/disable/add sources here)
├── data/
│   ├── master-cves.json       # master index: exactly one entry per CVE + GHSA alias map
│   ├── cves/YYYY-MM/DD.json   # full records, one shard per publication day (one record per line)
│   ├── unverified.json        # unconfirmed disclosures
│   ├── state.json             # last successful window, last finalised month, pending lookups
│   └── reference/cwe-names.json
├── reports/
│   ├── dashboard.md / dashboard.csv
│   ├── daily-cves/README.md   # index of days → one table page per publication day (displayed on GitHub)
│   ├── daily-cves/YYYY/MM/YYYY-MM-DD.md (busy days split into -part2, -part3… to stay displayable)
│   ├── daily/YYYY/MM/YYYY-MM-DD.md (+ -new-cves.csv)   # what changed in each run
│   ├── monthly/README.md      # index of all monthly archives
│   └── YYYY/MM-Month/
│       ├── CVE-Report-YYYY-MM.md
│       ├── CVE-Report-YYYY-MM.csv
│       ├── CVE-Report-YYYY-MM.meta.json   # status: interim | final
│       └── history/                       # earlier versions, never deleted
├── .github/workflows/cve-intelligence.yml
├── src/
│   ├── main.py, pipeline.py
│   ├── config/         settings loader (secrets only from environment)
│   ├── common/         HTTP client (retries, backoff, rate limits), text/URL utils, safe logging
│   ├── data_sources/   plugin base classes + registry
│   ├── collectors/     one module per source
│   ├── processing/     normalisation, correlation/dedup, storage, validation
│   ├── reporting/      tables, daily/monthly/dashboard builders, CSV export
│   └── notifications/  email composition + SMTP
└── tests/              offline end-to-end and unit tests (run on every workflow run)
```

**Why the database is sharded:** NVD now publishes about 15,000+ CVEs a month (November 2026: 16,267), which is roughly 40 MB of full records per month. A single file would pass GitHub's 100 MB file limit within weeks. `master-cves.json` is still the single index of which CVEs exist. Each full record lives in exactly one daily shard (about 1–2 MB), chosen by its publication date, which never changes.

## Setup

### 1. GitHub Actions permissions

The workflow requests only `contents: write`, which it needs to commit data back to the repository. If your organisation restricts this, go to **Settings → Actions → General → Workflow permissions** and allow **Read and write permissions**.

### 2. Secrets

Add these under **Settings → Secrets and variables → Actions → New repository secret**:

| Secret | Required | Purpose |
|---|---|---|
| `NVD_API_KEY` | Recommended | Free key from <https://nvd.nist.gov/developers/request-an-api-key>. Without it the NVD limit is 5 requests per 30 s. Runs still work, but CVE lookups are slower. |
| `SMTP_HOST` | For email | e.g. `smtp.gmail.com`, `smtp.office365.com` |
| `SMTP_PORT` | For email | `587` (STARTTLS) or `465` (SSL) |
| `SMTP_SECURITY` | Optional | `starttls` (default for 587), `ssl` (default for 465), or `none` |
| `SMTP_USERNAME` | For email | SMTP login |
| `SMTP_PASSWORD` | For email | SMTP password. **Gmail:** use an [App Password](https://myaccount.google.com/apppasswords) (2-Step Verification must be on), not your normal password. |
| `EMAIL_FROM` | For email | Sender address (defaults to `SMTP_USERNAME`) |
| `EMAIL_TO` | For email | One or more recipients, comma-separated |

`GITHUB_TOKEN` is provided automatically. If the email secrets are missing, runs still succeed and simply skip email.

### 3. Verify email

**Actions → CVE Intelligence → Run workflow → mode = `test-email`.** This sends one test message and fails loudly if SMTP is misconfigured.

### 4. Initial backfill (November 2026)

**Actions → CVE Intelligence → Run workflow** with:

- mode: `backfill`
- start_date: `2026-11-01`
- end_date: `2026-11-30`

This collects every CVE published in that range, enriches each one, and writes `reports/2026/11-November/CVE-Report-2026-11.{md,csv}` plus the dashboard. It then commits and pushes, and emails the monthly summary.

If you run it before the month has ended, the report is marked **INTERIM** and refreshed by each daily run. On the first daily run of the next month it is **finalised**. The interim copy is preserved in `history/`.

### 5. Daily operation

Nothing else is needed. The schedule runs at 09:00 Amman time every day. Daily runs continue from the end of the last successful window (with a 2-hour overlap), so a missed day is caught up automatically, up to 30 days back.

## Running manually

**From GitHub:** use **Actions → CVE Intelligence → Run workflow** and pick a mode:

| Mode | Use |
|---|---|
| `daily` | Normal incremental update (also refreshes the current month's interim archive) |
| `backfill` | Collect a date range (`start_date`, `end_date`). Writes monthly reports for each month in the range. |
| `monthly` | Finalise a month (`month` = `YYYY-MM`; empty = previous month). Final reports are protected; tick `force` to regenerate (the old copy goes to `history/`). |
| `test-email` | SMTP check |

**Locally:**

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env          # fill in what you have
python -m pytest -q
python -m src.main run --mode backfill --start 2026-11-01 --end 2026-11-30
python -m src.main run --mode daily
python -m src.main validate
python -m src.main notify --kind test
python -m src.main run --mode daily --sources nvd,cisa_kev   # run a subset of sources
```

## Reports and emails

**Viewing on GitHub.** GitHub only displays Markdown and CSV files as formatted pages or tables when they are small (roughly 512 KB). A month of CVEs is about 15 MB, so the full tables are published as **one page per publication day** under [`reports/daily-cves/`](reports/daily-cves/README.md). Each page stays under 400 KB, and busy days are split into parts. The dashboard and monthly reports link to these pages. The monthly CSV files remain the complete downloadable archive.

Every CVE table has these columns, sorted by severity and then by newest publication date:

`| CVE ID | Published Date | Severity | CVSS | Vendor/Product | Description | Affected Versions | CWE | EPSS | Exploit Status | Source Count | Attention |`

- CVE ids link to NVD. Exploit, advisory and news links appear under *Exploit Status*.
- Each report has an executive summary, severity statistics, an *Active exploitation & CISA KEV* section, an *ATTENTION – Multiple Sources* section, highlights, and an *Unverified disclosures* section.
- CSV exports add more columns: CVSS vector and version, CWE names, EPSS percentile, KEV dates and ransomware use, exploitation status, zero-day indicator, NVD status, every source, and all exploit, advisory and news links.
- **Exploit Status** values:
  - *Actively exploited (CISA KEV)*
  - *Exploited (vendor confirmed)*
  - *Exploitation reported (unconfirmed)*: news reports only
  - *Public exploit available*
  - *PoC / detection template*
  - *No public exploit found*: none in the monitored sources
- **Zero-day indicator** is set only when a source explicitly says so (Microsoft's "Exploited/Publicly disclosed" flags at release, or articles calling it a zero-day). The evidence is stored in the record.

**Daily email** (sent only after the commit is pushed): new CVEs; Critical/High; exploitation, zero-day and KEV alerts; multiple-source alerts; important updates (CVSS changes, KEV additions, new exploits, EPSS jumps ≥ 0.10, new exploitation evidence); links to the report, CSV, dashboard and database at the exact commit.

**Monthly email** (when a month is finalised, and after a backfill): totals, Critical/High/Medium/Low counts, important vulnerabilities, multiple-source alerts, links to the Markdown and CSV archives, and the repository link.

**Failure email:** sent when email is configured, naming the failed stage (for example `collect`, `validate`, `git-commit`).

## Adding a new source

**An RSS or Atom feed needs no code.** Add it to `config/sources.yaml`:

```yaml
  my_vendor_psirt:
    enabled: true
    type: rss
    org: myvendor.com            # organisation id used for independent-source counting
    org_name: MyVendor PSIRT
    kind: vendor                 # official|government|vendor|advisory|exploit|research|news|community|enrichment
    url: https://myvendor.com/security/advisories.rss
    fetch_articles: true
```

**A new kind of source:** subclass `src.data_sources.base.BaseCollector`, return `Evidence` items from `collect()`, and reference the class:

```yaml
  my_feed:
    enabled: true
    class: src.collectors.my_feed:MyFeedCollector
    org: example-intel
    org_name: Example Intel
    kind: research
    requires: [EXAMPLE_API_KEY]   # skipped gracefully if the secret is absent
```

The core never needs changes: the correlation engine handles merging, dedup, counting and reporting.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Scheduled run shows the guard step "should_run=false" | Expected for the 05:00 UTC trigger, which exists only in case Jordan reintroduces UTC+4. Also expected if today's run already completed. |
| NVD `HTTP 403`/`429`, slow runs | Rate limiting. Add `NVD_API_KEY`. The client already retries with backoff and honours `Retry-After`. |
| A source fails (e.g. `HTTP 503` from a news site) | The run continues without it. The error is listed in the daily report and email under *Source issues*. |
| `git push` rejected | Another run pushed first. The workflow rebases and retries 3 times, and runs never overlap (concurrency group). |
| Push fails with permission denied | Enable *Read and write permissions* for workflows (Setup, step 1). |
| No email | Check the secrets, then run mode `test-email`. For Gmail, use an App Password. The success email is only sent after a successful push. |
| `Validation failed` | The integrity check found a duplicate or an inconsistency, so nothing was committed. Run `python -m src.main validate` locally for details. |
| "Final report … already exists" | The archive is protected. Re-run mode `monthly` with `force` to regenerate (the old copy goes to `history/`). |
| Scheduled runs stopped | GitHub pauses schedules after 60 days without repository activity. Daily commits normally prevent this; re-enable under Actions if needed. |
| GitHub scheduled runs start late | GitHub may delay cron triggers during busy periods. The guard uses the trigger that fired, not the wall clock, so delayed runs still execute. |

## Known limitations

- **News backfill depth.** RSS feeds only contain recent items (typically 1–3 weeks), so a backfill picks up older news only through Hacker News (date-range search), Exploit-DB, GitHub advisories, MSRC and KEV. Coverage from news outlets builds up through daily runs.
- **EPSS latency.** New CVEs usually get an EPSS score 1–2 days after publication. Until then the value shows "Not available", and later runs fill it in.
- **NVD analysis backlog.** Many new CVEs are "Awaiting Analysis" with no NVD CVSS or CPE data. When a reviewed GitHub advisory exists, its score is shown and labelled. Otherwise the value is "Not available", and the record updates automatically when NVD finishes its analysis.
- Article bodies are only fetched (max 60 per run) when the RSS summary has no CVE id but the headline looks vulnerability-related. Only the `<article>` element is scanned, to avoid picking up "related stories" sidebars.
