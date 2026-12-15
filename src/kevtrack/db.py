"""Database access: connection, schema and the writes for each feed."""

from __future__ import annotations

import os
from datetime import date
from importlib.resources import files

import psycopg
from psycopg.types.json import Jsonb

from .sources import EpssFile, KevCatalog
from .validate import Report

DEFAULT_URL = "postgresql://kev@localhost:5433/kevtrack"


def connect(url: str | None = None) -> psycopg.Connection:
    return psycopg.connect(url or os.environ.get("KEVTRACK_DATABASE_URL", DEFAULT_URL))


def init_schema(conn: psycopg.Connection) -> None:
    conn.execute(files("kevtrack").joinpath("schema.sql").read_text())
    conn.commit()


def record_run(conn, source: str, data_date: date | None, status: str, rows: int, report: Report) -> int:
    row = conn.execute(
        """INSERT INTO ingest_run (source, data_date, status, rows_stored, errors, warnings)
           VALUES (%s, %s, %s, %s, %s, %s) RETURNING id""",
        (source, data_date, status, rows, Jsonb(report.errors), Jsonb(report.warnings)),
    ).fetchone()
    return row[0]


def latest_kev_count(conn) -> int | None:
    row = conn.execute(
        """SELECT count(*) FROM kev_snapshot
           WHERE snapshot_date = (SELECT max(snapshot_date) FROM kev_snapshot)"""
    ).fetchone()
    return row[0] or None


def previous_epss_model(conn, before: date) -> str | None:
    row = conn.execute(
        """SELECT model_version FROM epss_score WHERE score_date < %s
           ORDER BY score_date DESC LIMIT 1""",
        (before,),
    ).fetchone()
    return row[0] if row else None


def tracked_cves(conn) -> set[str]:
    """Every CVE that has ever been in a KEV snapshot."""
    return {r[0] for r in conn.execute("SELECT DISTINCT cve_id FROM kev_snapshot")}


def store_kev(conn, cat: KevCatalog) -> int:
    """Replace the snapshot for this release date (re-running a day is harmless)."""
    conn.execute("DELETE FROM kev_snapshot WHERE snapshot_date = %s", (cat.released,))
    with conn.cursor() as cur:
        cur.executemany(
            """INSERT INTO kev_snapshot (snapshot_date, catalog_version, cve_id, vendor, product,
                   name, date_added, due_date, ransomware, cwes)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
            [
                (cat.released, cat.version, e.cve_id, e.vendor, e.product, e.name,
                 e.date_added, e.due_date, e.ransomware, list(e.cwes))
                for e in cat.entries
            ],
        )
    return len(cat.entries)


def store_epss(conn, f: EpssFile) -> int:
    conn.execute("DELETE FROM epss_score WHERE score_date = %s", (f.score_date,))
    with conn.cursor() as cur:
        cur.executemany(
            """INSERT INTO epss_score (score_date, cve_id, epss, percentile, model_version)
               VALUES (%s, %s, %s, %s, %s)""",
            [(f.score_date, s.cve_id, s.epss, s.percentile, f.model_version) for s in f.scores],
        )
    return len(f.scores)
