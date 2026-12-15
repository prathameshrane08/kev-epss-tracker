"""Read-only HTTP API over the stored data."""

from __future__ import annotations

import re
from datetime import date, timedelta

from fastapi import Depends, FastAPI, HTTPException, Query

from . import changes, db

app = FastAPI(title="KEV / EPSS tracker", version="0.1.0")


def get_conn():
    conn = db.connect()
    try:
        yield conn
    finally:
        conn.close()


@app.get("/health")
def health(conn=Depends(get_conn)):
    conn.execute("SELECT 1")
    return {"status": "ok"}


@app.get("/runs")
def runs(limit: int = Query(20, le=200), conn=Depends(get_conn)):
    rows = conn.execute(
        """SELECT id, source, data_date, fetched_at, status, rows_stored, errors, warnings
           FROM ingest_run ORDER BY id DESC LIMIT %s""",
        (limit,),
    ).fetchall()
    keys = ["id", "source", "data_date", "fetched_at", "status", "rows_stored", "errors", "warnings"]
    return [dict(zip(keys, r)) for r in rows]


@app.get("/changes")
def get_changes(
    start: date | None = None,
    end: date | None = None,
    min_delta: float = Query(0.1, ge=0, le=1),
    conn=Depends(get_conn),
):
    end = end or date.today()
    start = start or end - timedelta(days=7)
    if start >= end:
        raise HTTPException(422, "start must be before end")
    return {
        "kev": changes.kev_changes(conn, start, end),
        "epss": changes.epss_movers(conn, start, end, min_delta=min_delta),
    }


@app.get("/cve/{cve_id}")
def get_cve(cve_id: str, conn=Depends(get_conn)):
    cve_id = cve_id.upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
        raise HTTPException(422, "not a CVE id")
    result = changes.cve_history(conn, cve_id)
    if not result["in_kev"] and not result["epss"]:
        raise HTTPException(404, f"{cve_id} is not tracked")
    return result
