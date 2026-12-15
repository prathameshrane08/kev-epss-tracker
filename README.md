# KEV / EPSS tracker

Tracks two public exploitation signals day by day in PostgreSQL and shows what changed:

- **CISA KEV**: vulnerabilities known to be exploited in the wild.
- **FIRST EPSS**: the daily probability that a CVE will be exploited in the next 30 days.

Design rule: **check a feed before trusting it.** Every download is parsed and validated first.
A feed that fails a check is rejected as a whole and nothing is written, and every attempt is
logged with the reason. Data and its log row are written in one transaction.

## Quick start

Needs Python 3.11+ and PostgreSQL.

```bash
python -m venv .venv && .venv/bin/pip install -e ".[dev]"
export KEVTRACK_DATABASE_URL=postgresql://user@localhost:5432/kevtrack   # default: kev@localhost:5433/kevtrack
kevtrack init-db
kevtrack ingest              # today's KEV catalog + the latest EPSS scores
kevtrack backfill --days 30  # EPSS history for every tracked CVE
kevtrack changes --start 2026-12-08 --end 2026-12-15 --min-delta 0.3
kevtrack lag --start 2026-11-17 --end 2026-12-08   # EPSS before vs after KEV listing
kevtrack serve               # API docs at http://localhost:8000/docs
pytest -q                    # 38 tests; database tests use KEVTRACK_TEST_DATABASE_URL
```

Run `kevtrack ingest` once a day (cron or launchd) to build the history.

## What is stored

| Table | One row per | Why |
|---|---|---|
| `kev_snapshot` | CVE per catalog release | Full daily snapshots, so additions, **removals** and flag changes (ransomware use becoming "Known") can be diffed exactly |
| `epss_score` | CVE per day | Only CVEs that have ever been in KEV (~1,800 of ~300,000), with the EPSS model version |
| `ingest_run` | download attempt | `stored`, `rejected` or `failed`, with the errors and warnings |

## Checks before storing

| Check | Result |
|---|---|
| KEV `count` field matches the number of entries | reject |
| CVE ids well-formed, no duplicates | reject |
| KEV entry added in the future | reject |
| KEV shrank by more than 1 % (min. 3 entries) since the last snapshot: likely a truncated download | reject |
| KEV entry due before it was added | warning |
| EPSS file dated a different day than requested | reject |
| EPSS file has fewer than 100,000 rows (truncated) | reject |
| EPSS score or percentile outside [0, 1], duplicate rows, changed columns | reject |
| EPSS **model version changed** since the previous day | warning; the change report marks movements across it as *not comparable*, because they reflect the new model, not new evidence |
| Tracked CVE has no EPSS score yet (new CVE) | warning |

## API

| Path | Returns |
|---|---|
| `GET /changes?start=&end=&min_delta=` | KEV additions / removals / ransomware flips, and the largest EPSS moves |
| `GET /cve/{id}` | KEV status and the EPSS time series |
| `GET /runs` | Recent ingest attempts with their errors and warnings |

When tracking started after `start`, removals cannot be known. The answer then says
`"removed": null` and explains its `basis`, rather than reporting "no removals".

## First finding (30 days of data, 16 Nov – 15 Dec 2026)

`kevtrack lag` for CVEs added to KEV between 17 Nov and 8 Dec 2026:

- 34 CVEs listed; 26 had an EPSS score both the day before listing and 7 days after.
- Median EPSS: **0.0074 the day before listing**, 0.0285 a week later.
- Only **1 of 26** had EPSS ≥ 0.1 before CISA listed it; **8 of 26** rose by ≥ 0.1 within the week.

In this window, KEV was the earlier signal for these vulnerabilities, and EPSS caught up
afterwards. A prioritisation that relied on EPSS alone would have ranked most of them low on
the day they were confirmed as exploited.

Caveat: one month, 26 CVEs, one EPSS model version. This is an observation, not a general result.

## Limits and next steps

- KEV history starts with the first stored snapshot. Earlier additions are inferred from
  `date_added`, and earlier removals are unknown.
- Not yet scheduled. A daily cron or launchd job is the next step.
- Next: add NVD and GitHub Security Advisories (CVSS, affected products); a graph of
  CVE → CWE → vendor/product; and a daily brief written by an LLM in which every number is
  checked against the database before it is shown.
