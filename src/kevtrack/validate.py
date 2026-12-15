"""Checks a feed has to pass before anything is stored.

Errors reject the whole download (nothing is written). Warnings are stored with
the run so that a person can see them, but the data is kept.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date, timedelta

from .sources import EpssFile, KevCatalog

CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")

# A KEV catalog that suddenly shrinks is far more likely a truncated download than
# CISA removing many entries at once (removals happen, but one or two at a time).
MAX_KEV_SHRINK = 0.01
MAX_KEV_REMOVALS = 3  # always allow a few, so small catalogs don't reject a normal removal
MIN_EPSS_ROWS = 100_000  # a full daily file has ~300k CVEs


@dataclass
class Report:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors

    def as_dict(self) -> dict:
        return {"errors": self.errors, "warnings": self.warnings}


def check_kev(cat: KevCatalog, today: date, previous_count: int | None = None) -> Report:
    r = Report()
    n = len(cat.entries)
    if n != cat.declared_count:
        r.errors.append(f"feed says count={cat.declared_count} but contains {n} entries")

    ids = [e.cve_id for e in cat.entries]
    bad = [i for i in ids if not CVE_ID.match(i)]
    if bad:
        r.errors.append(f"{len(bad)} malformed CVE ids, e.g. {bad[:3]}")
    if len(set(ids)) != len(ids):
        r.errors.append(f"{len(ids) - len(set(ids))} duplicate CVE ids")

    future = [e.cve_id for e in cat.entries if e.date_added > today + timedelta(days=1)]
    if future:
        r.errors.append(f"{len(future)} entries added in the future, e.g. {future[:3]}")

    odd_due = [e.cve_id for e in cat.entries if e.due_date and e.due_date < e.date_added]
    if odd_due:
        r.warnings.append(f"{len(odd_due)} entries are due before they were added, e.g. {odd_due[:3]}")

    allowed = max(MAX_KEV_REMOVALS, int(previous_count * MAX_KEV_SHRINK)) if previous_count else 0
    if previous_count and previous_count - n > allowed:
        r.errors.append(
            f"catalog shrank from {previous_count} to {n} entries; refusing it as a likely truncated download"
        )
    return r


def check_epss(
    f: EpssFile,
    requested: date,
    previous_model: str | None = None,
    min_rows: int = MIN_EPSS_ROWS,
) -> Report:
    r = Report()
    if f.score_date != requested:
        r.errors.append(f"asked for {requested} but the file is dated {f.score_date}")
    if f.row_count < min_rows:
        r.errors.append(f"only {f.row_count} rows (expected at least {min_rows}); file looks truncated")
    if f.duplicates:
        r.errors.append(f"{f.duplicates} duplicate CVE rows")

    out_of_range = [s.cve_id for s in f.scores if not (0 <= s.epss <= 1 and 0 <= s.percentile <= 1)]
    if out_of_range:
        r.errors.append(f"{len(out_of_range)} scores outside [0, 1], e.g. {out_of_range[:3]}")
    bad = [s.cve_id for s in f.scores if not CVE_ID.match(s.cve_id)]
    if bad:
        r.errors.append(f"{len(bad)} malformed CVE ids, e.g. {bad[:3]}")

    if previous_model and previous_model != f.model_version:
        # Not an error: the data is fine. But a jump across a model change is not
        # a change in risk, so the change report must not present it as one.
        r.warnings.append(
            f"EPSS model changed from {previous_model} to {f.model_version}; "
            "scores before and after are not directly comparable"
        )
    return r
