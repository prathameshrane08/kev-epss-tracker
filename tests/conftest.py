"""Test helpers: small fake feeds and a throwaway database.

Tests never touch the network. Database tests use KEVTRACK_TEST_DATABASE_URL
(default: the kevtrack_test database on the local cluster) and are skipped if it is
not reachable.
"""

from __future__ import annotations

import gzip
import json
import os
from datetime import date

import psycopg
import pytest

from kevtrack import db

TEST_URL = os.environ.get("KEVTRACK_TEST_DATABASE_URL", "postgresql://kev@localhost:5433/kevtrack_test")


def kev_json(entries: list[dict], released: str = "2026-12-15", count: int | None = None) -> bytes:
    vulns = [
        {
            "cveID": e["cve"],
            "vendorProject": e.get("vendor", "Acme"),
            "product": e.get("product", "Widget"),
            "vulnerabilityName": f"{e['cve']} test vulnerability",
            "dateAdded": e.get("added", "2026-12-01"),
            "dueDate": e.get("due", "2026-12-22"),
            "knownRansomwareCampaignUse": e.get("ransomware", "Unknown"),
            "cwes": e.get("cwes", ["CWE-79"]),
        }
        for e in entries
    ]
    return json.dumps(
        {
            "title": "test",
            "catalogVersion": released.replace("-", "."),
            "dateReleased": f"{released}T12:00:00.000Z",
            "count": len(vulns) if count is None else count,
            "vulnerabilities": vulns,
        }
    ).encode()


def epss_gz(day: str, scores: dict[str, float], model: str = "v2026.06.15", filler: int = 0, raw_rows: list[str] = ()) -> bytes:
    """A daily EPSS file. ``filler`` adds unrelated CVEs so row-count checks can pass."""
    lines = [f"#model_version:{model},score_date:{day}T12:00:00Z", "cve,epss,percentile"]
    lines += [f"{cve},{score:.5f},{min(score + 0.05, 1):.5f}" for cve, score in scores.items()]
    lines += [f"CVE-1999-{i:05d},0.00100,0.10000" for i in range(filler)]
    lines += list(raw_rows)
    return gzip.compress(("\n".join(lines) + "\n").encode())


class FakeWeb:
    """Stands in for ``download``: returns registered bytes or raises like a 404."""

    def __init__(self, pages: dict[str, bytes] | None = None):
        self.pages = dict(pages or {})

    def __call__(self, url: str) -> bytes:
        from kevtrack.sources import FeedError

        if url not in self.pages:
            raise FeedError(f"download failed for {url}: HTTP Error 404")
        return self.pages[url]


@pytest.fixture
def conn():
    try:
        c = psycopg.connect(TEST_URL, connect_timeout=2)
    except psycopg.OperationalError as exc:
        pytest.skip(f"test database not reachable: {exc}")
    c.execute("DROP TABLE IF EXISTS kev_snapshot, epss_score, ingest_run")
    c.commit()
    db.init_schema(c)
    yield c
    c.close()


D = date.fromisoformat
