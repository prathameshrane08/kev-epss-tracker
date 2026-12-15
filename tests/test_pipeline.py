"""Ingest, change detection and API against a real PostgreSQL database."""

from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from conftest import TEST_URL, D, FakeWeb, epss_gz, kev_json
from kevtrack import api, changes, db, ingest
from kevtrack.sources import EPSS_URL, KEV_URL

DAY1, DAY2 = D("2026-12-14"), D("2026-12-15")
A, B, C = "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"


def epss_url(day):
    return EPSS_URL.format(day=day.isoformat())


def run_kev(conn, today, entries, released):
    return ingest.ingest_kev(conn, today, FakeWeb({KEV_URL: kev_json(entries, released=released)}))


def run_epss(conn, day, scores, model="v2026.06.15"):
    web = FakeWeb({epss_url(day): epss_gz(day.isoformat(), scores, model=model, filler=10)})
    return ingest.ingest_epss(conn, day, web, min_rows=5)


def runs(conn):
    return conn.execute("SELECT source, data_date, status, rows_stored FROM ingest_run ORDER BY id").fetchall()


# ---- ingest --------------------------------------------------------------

def test_kev_then_epss_are_stored_and_logged(conn):
    assert run_kev(conn, DAY2, [{"cve": A}, {"cve": B}], "2026-12-15")[0] == "stored"
    status, report = run_epss(conn, DAY2, {A: 0.3, B: 0.6, "CVE-2026-9999": 0.9})
    assert status == "stored" and report.ok
    stored = conn.execute("SELECT cve_id FROM epss_score ORDER BY cve_id").fetchall()
    assert [r[0] for r in stored] == [A, B]  # untracked CVEs are not kept
    assert runs(conn) == [("kev", DAY2, "stored", 2), ("epss", DAY2, "stored", 2)]


def test_epss_before_any_kev_fails_clearly(conn):
    status, report = run_epss(conn, DAY2, {A: 0.3})
    assert status == "failed" and "ingest KEV first" in report.errors[0]


def test_missing_epss_scores_are_reported_as_a_warning(conn):
    run_kev(conn, DAY2, [{"cve": A}, {"cve": B}], "2026-12-15")
    status, report = run_epss(conn, DAY2, {A: 0.3})
    assert status == "stored" and "1 tracked CVEs have no EPSS score" in report.warnings[0]


def test_rejected_kev_keeps_the_previous_snapshot_untouched(conn):
    many = [{"cve": f"CVE-2026-{i:04d}"} for i in range(1, 201)]
    run_kev(conn, DAY1, many, "2026-12-14")
    status, report = run_kev(conn, DAY2, many[:150], "2026-12-15")  # 25 % gone: truncated download
    assert status == "rejected" and "shrank" in report.errors[0]
    assert conn.execute("SELECT DISTINCT snapshot_date FROM kev_snapshot").fetchall() == [(DAY1,)]
    assert runs(conn)[-1] == ("kev", DAY2, "rejected", 0)


def test_failed_download_is_recorded(conn):
    status, report = ingest.ingest_kev(conn, DAY2, FakeWeb())
    assert status == "failed" and "404" in report.errors[0]
    assert runs(conn) == [("kev", None, "failed", 0)]


def test_running_the_same_day_twice_does_not_duplicate_rows(conn):
    run_kev(conn, DAY2, [{"cve": A}], "2026-12-15")
    run_kev(conn, DAY2, [{"cve": A}], "2026-12-15")
    run_epss(conn, DAY2, {A: 0.3})
    run_epss(conn, DAY2, {A: 0.3})
    assert conn.execute("SELECT count(*) FROM kev_snapshot").fetchone()[0] == 1
    assert conn.execute("SELECT count(*) FROM epss_score").fetchone()[0] == 1


def test_latest_epss_falls_back_to_yesterday_when_today_is_not_published(conn):
    run_kev(conn, DAY2, [{"cve": A}], "2026-12-15")
    web = FakeWeb({epss_url(DAY1): epss_gz(DAY1.isoformat(), {A: 0.3}, filler=200_000)})
    day, status, _ = ingest.ingest_latest_epss(conn, DAY2, web)
    assert (day, status) == (DAY1, "stored")


def test_backfill_loads_oldest_first(conn):
    run_kev(conn, DAY2, [{"cve": A}], "2026-12-15")
    days = [DAY2 - timedelta(days=i) for i in (3, 2, 1)]
    web = FakeWeb({epss_url(d): epss_gz(d.isoformat(), {A: 0.1}, filler=200_000) for d in days})
    assert ingest.backfill_epss(conn, DAY2, 3, web) == [(d, "stored") for d in days]


# ---- changes -------------------------------------------------------------

def test_snapshot_diff_exact(conn):
    base = [{"cve": f"CVE-2025-{i:04d}"} for i in range(1, 201)]
    run_kev(conn, DAY1, base + [{"cve": A}, {"cve": B}], "2026-12-14")
    run_kev(conn, DAY2, base + [{"cve": B, "ransomware": "Known"}, {"cve": C, "added": "2026-12-15"}], "2026-12-15")
    result = changes.kev_changes(conn, DAY1, DAY2)
    assert result["basis"] == "snapshot diff 2026-12-14 -> 2026-12-15"
    assert [r["cve_id"] for r in result["added"]] == [C]
    assert [r["cve_id"] for r in result["removed"]] == [A]
    assert [r["cve_id"] for r in result["ransomware_now_known"]] == [B]


def test_with_one_snapshot_additions_come_from_date_added_and_removals_are_unknown(conn):
    run_kev(conn, DAY2, [{"cve": A, "added": "2026-12-01"}, {"cve": B, "added": "2026-12-15"}], "2026-12-15")
    result = changes.kev_changes(conn, DAY1, DAY2)
    assert [r["cve_id"] for r in result["added"]] == [B]
    assert result["removed"] is None and "not known" in result["basis"]


def test_epss_movers_respect_the_threshold(conn):
    run_kev(conn, DAY2, [{"cve": A}, {"cve": B}], "2026-12-15")
    run_epss(conn, DAY1, {A: 0.10, B: 0.50})
    run_epss(conn, DAY2, {A: 0.85, B: 0.55})
    result = changes.epss_movers(conn, DAY1, DAY2, min_delta=0.1)
    assert result["comparable"] is True
    assert result["movers"] == [{"cve_id": A, "epss_start": 0.1, "epss_end": 0.85, "delta": 0.75}]


def test_movement_across_a_model_change_is_flagged_not_hidden(conn):
    run_kev(conn, DAY2, [{"cve": A}], "2026-12-15")
    run_epss(conn, DAY1, {A: 0.10})
    status, report = run_epss(conn, DAY2, {A: 0.60}, model="v2027.01.01")
    assert status == "stored" and "not directly comparable" in report.warnings[0]
    result = changes.epss_movers(conn, DAY1, DAY2)
    assert result["comparable"] is False and result["movers"][0]["cve_id"] == A


def test_epss_before_and_after_kev_listing(conn):
    listed = D("2026-12-10")
    run_kev(conn, DAY2, [{"cve": A, "added": "2026-12-10"}, {"cve": B, "added": "2026-12-10"},
                         {"cve": C, "added": "2026-12-10"}], "2026-12-15")
    run_epss(conn, listed - timedelta(days=1), {A: 0.01, B: 0.30})       # C: no score yet
    run_epss(conn, listed + timedelta(days=3), {A: 0.40, B: 0.35, C: 0.9})
    r = changes.epss_around_kev_listing(conn, D("2026-12-01"), DAY2, after_days=3)
    assert (r["listed"], r["compared"]) == (3, 2)        # C has no "before" score, so it is not compared
    assert (r["already_high_before"], r["rose_after"]) == (1, 1)  # B was already high; A rose
    assert r["median_before"] == pytest.approx(0.155) and r["median_after"] == pytest.approx(0.375)


# ---- API -----------------------------------------------------------------

@pytest.fixture
def client(conn, monkeypatch):
    monkeypatch.setenv("KEVTRACK_DATABASE_URL", TEST_URL)
    run_kev(conn, DAY2, [{"cve": A, "added": "2026-12-15"}], "2026-12-15")
    run_epss(conn, DAY1, {A: 0.10})
    run_epss(conn, DAY2, {A: 0.70})
    return TestClient(api.app)


def test_api_changes_and_cve_history(client):
    body = client.get("/changes", params={"start": "2026-12-14", "end": "2026-12-15"}).json()
    assert [r["cve_id"] for r in body["kev"]["added"]] == [A]
    assert body["epss"]["movers"][0]["delta"] == pytest.approx(0.6)
    cve = client.get(f"/cve/{A.lower()}").json()
    assert cve["in_kev"] and [p["epss"] for p in cve["epss"]] == [0.1, 0.7]


def test_api_rejects_bad_input_and_unknown_cves(client):
    assert client.get("/cve/not-a-cve").status_code == 422
    assert client.get("/cve/CVE-2020-1234").status_code == 404
    assert client.get("/changes", params={"start": "2026-12-15", "end": "2026-12-14"}).status_code == 422
    assert client.get("/runs").status_code == 200
