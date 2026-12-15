"""What changed between two days: KEV membership and EPSS movement."""

from __future__ import annotations

from datetime import date


def _snapshot_on_or_before(conn, day: date) -> date | None:
    row = conn.execute("SELECT max(snapshot_date) FROM kev_snapshot WHERE snapshot_date <= %s", (day,)).fetchone()
    return row[0]


def kev_changes(conn, start: date, end: date) -> dict:
    """Additions, removals and ransomware-flag changes between two days.

    With two stored snapshots the answer is an exact diff. If tracking started after
    ``start``, removals are unknowable, so additions fall back to KEV's own
    ``date_added`` field and the result says so in ``basis``.
    """
    s_end = _snapshot_on_or_before(conn, end)
    if s_end is None:
        return {"basis": "no snapshot", "added": [], "removed": [], "ransomware_now_known": []}
    s_start = _snapshot_on_or_before(conn, start)

    if s_start is None or s_start == s_end:
        added = conn.execute(
            """SELECT cve_id, vendor, product, date_added, due_date, ransomware FROM kev_snapshot
               WHERE snapshot_date = %s AND date_added > %s AND date_added <= %s
               ORDER BY date_added, cve_id""",
            (s_end, start, end),
        ).fetchall()
        return {
            "basis": f"date_added in snapshot {s_end} (removals not known before tracking started)",
            "added": [_kev_row(r) for r in added],
            "removed": None,
            "ransomware_now_known": None,
        }

    added = conn.execute(
        """SELECT b.cve_id, b.vendor, b.product, b.date_added, b.due_date, b.ransomware
           FROM kev_snapshot b
           WHERE b.snapshot_date = %(e)s AND NOT EXISTS (
               SELECT 1 FROM kev_snapshot a WHERE a.snapshot_date = %(s)s AND a.cve_id = b.cve_id)
           ORDER BY b.date_added, b.cve_id""",
        {"s": s_start, "e": s_end},
    ).fetchall()
    removed = conn.execute(
        """SELECT a.cve_id, a.vendor, a.product, a.date_added, a.due_date, a.ransomware
           FROM kev_snapshot a
           WHERE a.snapshot_date = %(s)s AND NOT EXISTS (
               SELECT 1 FROM kev_snapshot b WHERE b.snapshot_date = %(e)s AND b.cve_id = a.cve_id)
           ORDER BY a.cve_id""",
        {"s": s_start, "e": s_end},
    ).fetchall()
    flipped = conn.execute(
        """SELECT b.cve_id, b.vendor, b.product, b.date_added, b.due_date, b.ransomware
           FROM kev_snapshot a JOIN kev_snapshot b USING (cve_id)
           WHERE a.snapshot_date = %(s)s AND b.snapshot_date = %(e)s
             AND a.ransomware <> 'Known' AND b.ransomware = 'Known'
           ORDER BY b.cve_id""",
        {"s": s_start, "e": s_end},
    ).fetchall()
    return {
        "basis": f"snapshot diff {s_start} -> {s_end}",
        "added": [_kev_row(r) for r in added],
        "removed": [_kev_row(r) for r in removed],
        "ransomware_now_known": [_kev_row(r) for r in flipped],
    }


def _kev_row(r) -> dict:
    return {"cve_id": r[0], "vendor": r[1], "product": r[2], "date_added": r[3], "due_date": r[4], "ransomware": r[5]}


def epss_movers(conn, start: date, end: date, min_delta: float = 0.1, limit: int = 20) -> dict:
    """CVEs whose EPSS score moved by at least ``min_delta`` between the two days.

    If the EPSS model changed in between, the movement is still listed but marked as
    not comparable: it reflects the new model, not new evidence of exploitation.
    """
    rows = conn.execute(
        """SELECT b.cve_id, a.epss, b.epss, b.epss - a.epss AS delta,
                  a.model_version, b.model_version
           FROM epss_score a JOIN epss_score b USING (cve_id)
           WHERE a.score_date = %s AND b.score_date = %s AND abs(b.epss - a.epss) >= %s
           ORDER BY abs(b.epss - a.epss) DESC, b.cve_id
           LIMIT %s""",
        (start, end, min_delta, limit),
    ).fetchall()
    models = conn.execute(
        "SELECT DISTINCT model_version FROM epss_score WHERE score_date BETWEEN %s AND %s", (start, end)
    ).fetchall()
    comparable = len(models) <= 1
    return {
        "start": start,
        "end": end,
        "min_delta": min_delta,
        "comparable": comparable,
        "note": None if comparable else "EPSS model changed in this window; movements partly reflect the new model",
        "movers": [
            {"cve_id": r[0], "epss_start": float(r[1]), "epss_end": float(r[2]), "delta": float(r[3])}
            for r in rows
        ],
    }


def cve_history(conn, cve_id: str) -> dict:
    kev = conn.execute(
        """SELECT min(snapshot_date), max(snapshot_date), max(date_added), max(due_date),
                  bool_or(ransomware = 'Known')
           FROM kev_snapshot WHERE cve_id = %s""",
        (cve_id,),
    ).fetchone()
    epss = conn.execute(
        "SELECT score_date, epss, percentile, model_version FROM epss_score WHERE cve_id = %s ORDER BY score_date",
        (cve_id,),
    ).fetchall()
    return {
        "cve_id": cve_id,
        "in_kev": kev[0] is not None,
        "kev": None if kev[0] is None else {
            "first_seen": kev[0], "last_seen": kev[1], "date_added": kev[2], "due_date": kev[3],
            "ransomware_known": kev[4],
        },
        "epss": [
            {"date": r[0], "epss": float(r[1]), "percentile": float(r[2]), "model_version": r[3]} for r in epss
        ],
    }


def epss_around_kev_listing(conn, start: date, end: date, after_days: int = 7, jump: float = 0.1) -> dict:
    """For CVEs added to KEV between ``start`` and ``end``: EPSS the day before listing
    vs ``after_days`` later. Shows whether EPSS saw the exploitation before CISA did.

    CVEs without a score on both days are counted but left out of the comparison.
    """
    rows = conn.execute(
        """WITH added AS (
               SELECT cve_id, date_added FROM kev_snapshot
               WHERE snapshot_date = (SELECT max(snapshot_date) FROM kev_snapshot)
                 AND date_added BETWEEN %(s)s AND %(e)s)
           SELECT a.cve_id, a.date_added, b.epss, l.epss
           FROM added a
           LEFT JOIN epss_score b ON b.cve_id = a.cve_id AND b.score_date = a.date_added - 1
           LEFT JOIN epss_score l ON l.cve_id = a.cve_id AND l.score_date = a.date_added + %(d)s
           ORDER BY a.date_added, a.cve_id""",
        {"s": start, "e": end, "d": after_days},
    ).fetchall()
    pairs = [(float(r[2]), float(r[3])) for r in rows if r[2] is not None and r[3] is not None]

    def median(xs):
        xs = sorted(xs)
        n = len(xs)
        return None if n == 0 else (xs[n // 2] if n % 2 else (xs[n // 2 - 1] + xs[n // 2]) / 2)

    return {
        "listed": len(rows),
        "compared": len(pairs),
        "after_days": after_days,
        "median_before": _round(median([b for b, _ in pairs])),
        "median_after": _round(median([a for _, a in pairs])),
        "already_high_before": sum(1 for b, _ in pairs if b >= jump),
        "rose_after": sum(1 for b, a in pairs if a - b >= jump),
    }


def _round(x: float | None) -> float | None:
    return None if x is None else round(x, 5)
