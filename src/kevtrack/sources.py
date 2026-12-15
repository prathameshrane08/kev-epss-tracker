"""Download and parse the two public feeds. No database code lives here.

- CISA KEV: vulnerabilities known to be exploited in the wild (one JSON file).
- FIRST EPSS: daily probability that a CVE is exploited in the next 30 days
  (one gzipped CSV per day, ~300k CVEs; first line carries the model version).
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import re
import ssl
import urllib.request
from dataclasses import dataclass
from datetime import date

import certifi

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-{day}.csv.gz"
USER_AGENT = "kev-epss-tracker/0.1"


class FeedError(Exception):
    """The feed could not be read or does not have the expected shape."""


@dataclass(frozen=True)
class KevEntry:
    cve_id: str
    vendor: str
    product: str
    name: str
    date_added: date
    due_date: date | None
    ransomware: str  # "Known" or "Unknown"
    cwes: tuple[str, ...]


@dataclass(frozen=True)
class KevCatalog:
    version: str
    released: date
    declared_count: int  # the "count" field the feed claims
    entries: list[KevEntry]


@dataclass(frozen=True)
class EpssScore:
    cve_id: str
    epss: float
    percentile: float


@dataclass(frozen=True)
class EpssFile:
    model_version: str
    score_date: date
    row_count: int  # all rows in the file, before filtering
    scores: list[EpssScore]  # only the CVEs we asked for (or all, if keep is None)
    duplicates: int = 0


def download(url: str, timeout: float = 60) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    tls = ssl.create_default_context(cafile=certifi.where())  # verified HTTPS on every Python build
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=tls) as resp:
            return resp.read()
    except Exception as exc:  # network errors, 404 for a day not published yet, ...
        raise FeedError(f"download failed for {url}: {exc}") from exc


def _date(value: str | None) -> date | None:
    return date.fromisoformat(value[:10]) if value else None


def parse_kev(raw: bytes) -> KevCatalog:
    try:
        data = json.loads(raw)
        entries = [
            KevEntry(
                cve_id=v["cveID"].strip(),
                vendor=v.get("vendorProject", ""),
                product=v.get("product", ""),
                name=v.get("vulnerabilityName", ""),
                date_added=_date(v["dateAdded"]),
                due_date=_date(v.get("dueDate")),
                ransomware=v.get("knownRansomwareCampaignUse", "Unknown"),
                cwes=tuple(v.get("cwes") or ()),
            )
            for v in data["vulnerabilities"]
        ]
        return KevCatalog(
            version=data["catalogVersion"],
            released=_date(data["dateReleased"]),
            declared_count=int(data["count"]),
            entries=entries,
        )
    except (ValueError, KeyError, TypeError) as exc:
        raise FeedError(f"KEV feed has an unexpected shape: {exc!r}") from exc


_HEADER = re.compile(r"#model_version:(?P<model>[^,]+),score_date:(?P<date>\d{4}-\d{2}-\d{2})")


def parse_epss(raw_gz: bytes, keep: set[str] | None = None) -> EpssFile:
    """Parse one daily EPSS file. ``keep`` limits the stored scores to those CVEs."""
    try:
        text = gzip.decompress(raw_gz).decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise FeedError(f"EPSS file is not valid gzip/UTF-8: {exc}") from exc

    lines = io.StringIO(text)
    match = _HEADER.match(lines.readline().strip())
    if not match:
        raise FeedError("EPSS file is missing the '#model_version:...,score_date:...' line")

    reader = csv.DictReader(lines)
    if reader.fieldnames != ["cve", "epss", "percentile"]:
        raise FeedError(f"EPSS columns changed: {reader.fieldnames}")

    scores: list[EpssScore] = []
    seen: set[str] = set()
    rows = duplicates = 0
    for row in reader:
        rows += 1
        cve = row["cve"]
        if cve in seen:
            duplicates += 1
            continue
        seen.add(cve)
        if keep is None or cve in keep:
            try:
                scores.append(EpssScore(cve, float(row["epss"]), float(row["percentile"])))
            except ValueError as exc:
                raise FeedError(f"EPSS row {rows} is not numeric: {row}") from exc

    return EpssFile(
        model_version=match["model"],
        score_date=date.fromisoformat(match["date"]),
        row_count=rows,
        scores=scores,
        duplicates=duplicates,
    )
