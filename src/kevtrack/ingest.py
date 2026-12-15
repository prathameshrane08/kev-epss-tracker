"""Fetch -> parse -> validate -> store, one feed and one day at a time.

Every attempt ends up in ``ingest_run``: stored, rejected (failed a check) or
failed (could not download or parse). Data is written in the same transaction as
its run row, so a crash never leaves half a day behind.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import date, timedelta

from . import db
from .sources import EPSS_URL, KEV_URL, FeedError, download, parse_epss, parse_kev
from .validate import MIN_EPSS_ROWS, Report, check_epss, check_kev

Fetch = Callable[[str], bytes]


def ingest_kev(conn, today: date, fetch: Fetch = download) -> tuple[str, Report]:
    try:
        cat = parse_kev(fetch(KEV_URL))
    except FeedError as exc:
        report = Report(errors=[str(exc)])
        db.record_run(conn, "kev", None, "failed", 0, report)
        conn.commit()
        return "failed", report

    report = check_kev(cat, today, previous_count=db.latest_kev_count(conn))
    if not report.ok:
        db.record_run(conn, "kev", cat.released, "rejected", 0, report)
        conn.commit()
        return "rejected", report

    rows = db.store_kev(conn, cat)
    db.record_run(conn, "kev", cat.released, "stored", rows, report)
    conn.commit()
    return "stored", report


def ingest_epss(conn, day: date, fetch: Fetch = download, min_rows: int = MIN_EPSS_ROWS) -> tuple[str, Report]:
    keep = db.tracked_cves(conn)
    if not keep:
        report = Report(errors=["no KEV snapshot stored yet: ingest KEV first so we know which CVEs to keep"])
        db.record_run(conn, "epss", day, "failed", 0, report)
        conn.commit()
        return "failed", report

    try:
        f = parse_epss(fetch(EPSS_URL.format(day=day.isoformat())), keep=keep)
    except FeedError as exc:
        report = Report(errors=[str(exc)])
        db.record_run(conn, "epss", day, "failed", 0, report)
        conn.commit()
        return "failed", report

    report = check_epss(f, day, previous_model=db.previous_epss_model(conn, day), min_rows=min_rows)
    missing = len(keep) - len(f.scores)
    if missing:
        # Normal for brand-new KEV entries that EPSS has not scored yet; worth seeing, not fatal.
        report.warnings.append(f"{missing} tracked CVEs have no EPSS score on {day}")
    if not report.ok:
        db.record_run(conn, "epss", day, "rejected", 0, report)
        conn.commit()
        return "rejected", report

    rows = db.store_epss(conn, f)
    db.record_run(conn, "epss", day, "stored", rows, report)
    conn.commit()
    return "stored", report


def ingest_latest_epss(conn, today: date, fetch: Fetch = download) -> tuple[date, str, Report]:
    """Today's EPSS file appears during the day; until then, take yesterday's."""
    for day in (today, today - timedelta(days=1)):
        status, report = ingest_epss(conn, day, fetch)
        if status != "failed" or not any("download failed" in e for e in report.errors):
            return day, status, report
    return day, status, report


def backfill_epss(conn, end: date, days: int, fetch: Fetch = download) -> list[tuple[date, str]]:
    """Load the previous ``days`` daily files, oldest first, so model-change checks see the right order."""
    out = []
    for i in range(days, 0, -1):
        day = end - timedelta(days=i)
        status, _ = ingest_epss(conn, day, fetch)
        out.append((day, status))
    return out
