"""Parsing and validation, no database needed."""

import gzip

import pytest

from conftest import D, epss_gz, kev_json
from kevtrack.sources import FeedError, parse_epss, parse_kev
from kevtrack.validate import check_epss, check_kev

TODAY = D("2026-12-15")


# ---- parsing -------------------------------------------------------------

def test_kev_is_parsed_with_dates_and_flags():
    cat = parse_kev(kev_json([{"cve": "CVE-2026-0001", "ransomware": "Known", "cwes": ["CWE-22"]}]))
    e = cat.entries[0]
    assert (cat.version, cat.released, cat.declared_count) == ("2026.12.15", TODAY, 1)
    assert (e.cve_id, e.date_added, e.ransomware, e.cwes) == ("CVE-2026-0001", D("2026-12-01"), "Known", ("CWE-22",))


@pytest.mark.parametrize("raw", [b"not json", b'{"vulnerabilities": []}', b'{"count": 1, "vulnerabilities": [{}]}'])
def test_kev_with_wrong_shape_is_a_feed_error(raw):
    with pytest.raises(FeedError):
        parse_kev(raw)


def test_epss_reads_model_and_date_and_keeps_only_requested_cves():
    f = parse_epss(epss_gz("2026-12-15", {"CVE-2026-0001": 0.5, "CVE-2026-0002": 0.2}, filler=3), keep={"CVE-2026-0001"})
    assert (f.model_version, f.score_date, f.row_count) == ("v2026.06.15", TODAY, 5)
    assert [(s.cve_id, s.epss) for s in f.scores] == [("CVE-2026-0001", 0.5)]


def test_epss_duplicates_are_counted_not_silently_merged():
    f = parse_epss(epss_gz("2026-12-15", {"CVE-2026-0001": 0.5}, raw_rows=["CVE-2026-0001,0.90000,0.99000"]))
    assert f.duplicates == 1
    assert f.scores[0].epss == 0.5  # first row kept; the check below rejects the file anyway


@pytest.mark.parametrize(
    "raw",
    [
        b"not gzip",
        gzip.compress(b"cve,epss,percentile\nCVE-2026-0001,0.1,0.2\n"),  # header line missing
        gzip.compress(b"#model_version:v1,score_date:2026-12-15T00:00:00Z\ncve,score\nCVE-2026-0001,0.1\n"),
        gzip.compress(b"#model_version:v1,score_date:2026-12-15T00:00:00Z\ncve,epss,percentile\nCVE-2026-0001,high,0.2\n"),
    ],
)
def test_epss_with_wrong_shape_is_a_feed_error(raw):
    with pytest.raises(FeedError):
        parse_epss(raw)


# ---- KEV checks ----------------------------------------------------------

def _kev(entries, **kw):
    return parse_kev(kev_json(entries, **kw))


def test_clean_kev_passes():
    assert check_kev(_kev([{"cve": "CVE-2026-0001"}, {"cve": "CVE-2026-0002"}]), TODAY).ok


def test_kev_count_mismatch_is_rejected():
    r = check_kev(_kev([{"cve": "CVE-2026-0001"}], count=2), TODAY)
    assert not r.ok and "count=2" in r.errors[0]


def test_kev_malformed_and_duplicate_ids_are_rejected():
    r = check_kev(_kev([{"cve": "CVE-26-1"}, {"cve": "CVE-2026-0002"}, {"cve": "CVE-2026-0002"}]), TODAY)
    assert any("malformed" in e for e in r.errors)
    assert any("duplicate" in e for e in r.errors)


def test_kev_entry_added_in_the_future_is_rejected():
    r = check_kev(_kev([{"cve": "CVE-2026-0001", "added": "2027-01-10"}]), TODAY)
    assert any("future" in e for e in r.errors)


def test_kev_due_before_added_is_only_a_warning():
    r = check_kev(_kev([{"cve": "CVE-2026-0001", "added": "2026-12-10", "due": "2026-12-01"}]), TODAY)
    assert r.ok and "due before" in r.warnings[0]


def test_kev_that_shrinks_more_than_one_percent_is_rejected_as_truncated():
    cat = _kev([{"cve": f"CVE-2026-{i:04d}"} for i in range(1000)])
    assert not check_kev(cat, TODAY, previous_count=1011).ok  # 11 gone, 1 % allows 10
    assert check_kev(cat, TODAY, previous_count=1010).ok


def test_a_few_removals_are_always_allowed_even_in_a_small_catalog():
    cat = _kev([{"cve": f"CVE-2026-{i:04d}"} for i in range(97)])
    assert check_kev(cat, TODAY, previous_count=100).ok  # 3 removals: normal
    assert not check_kev(cat, TODAY, previous_count=101).ok


# ---- EPSS checks ---------------------------------------------------------

def _epss(day="2026-12-15", scores=None, **kw):
    return parse_epss(epss_gz(day, scores or {"CVE-2026-0001": 0.4}, filler=10, **kw))


def test_clean_epss_passes():
    assert check_epss(_epss(), TODAY, min_rows=5).ok


def test_epss_for_the_wrong_day_is_rejected():
    r = check_epss(_epss(day="2026-12-14"), TODAY, min_rows=5)
    assert any("dated 2026-12-14" in e for e in r.errors)


def test_truncated_epss_file_is_rejected():
    r = check_epss(_epss(), TODAY, min_rows=1000)
    assert any("truncated" in e for e in r.errors)


def test_epss_score_out_of_range_is_rejected():
    r = check_epss(_epss(scores={"CVE-2026-0001": 1.7}), TODAY, min_rows=5)
    assert any("outside [0, 1]" in e for e in r.errors)


def test_duplicate_epss_rows_are_rejected():
    f = parse_epss(epss_gz("2026-12-15", {"CVE-2026-0001": 0.5}, filler=10, raw_rows=["CVE-2026-0001,0.9,0.99"]))
    assert any("duplicate" in e for e in check_epss(f, TODAY, min_rows=5).errors)


def test_epss_model_change_is_a_warning_not_an_error():
    r = check_epss(_epss(model="v2027.01.01"), TODAY, previous_model="v2026.06.15", min_rows=5)
    assert r.ok and "not directly comparable" in r.warnings[0]
