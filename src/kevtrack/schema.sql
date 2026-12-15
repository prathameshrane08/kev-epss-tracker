-- One row per CVE per KEV catalog release: a full daily snapshot, so that additions,
-- removals and field changes (e.g. ransomware use becoming "Known") can be diffed.
CREATE TABLE IF NOT EXISTS kev_snapshot (
    snapshot_date   date        NOT NULL,
    catalog_version text        NOT NULL,
    cve_id          text        NOT NULL,
    vendor          text        NOT NULL,
    product         text        NOT NULL,
    name            text        NOT NULL,
    date_added      date        NOT NULL,
    due_date        date,
    ransomware      text        NOT NULL,
    cwes            text[]      NOT NULL DEFAULT '{}',
    PRIMARY KEY (snapshot_date, cve_id)
);

-- EPSS scores, only for CVEs we track (everything that has ever been in KEV).
CREATE TABLE IF NOT EXISTS epss_score (
    score_date    date          NOT NULL,
    cve_id        text          NOT NULL,
    epss          numeric(6, 5) NOT NULL CHECK (epss BETWEEN 0 AND 1),
    percentile    numeric(6, 5) NOT NULL CHECK (percentile BETWEEN 0 AND 1),
    model_version text          NOT NULL,
    PRIMARY KEY (score_date, cve_id)
);
CREATE INDEX IF NOT EXISTS epss_score_cve ON epss_score (cve_id, score_date);

-- Every attempt is recorded, including rejected ones and why they were rejected.
CREATE TABLE IF NOT EXISTS ingest_run (
    id          bigserial   PRIMARY KEY,
    source      text        NOT NULL CHECK (source IN ('kev', 'epss')),
    data_date   date,
    fetched_at  timestamptz NOT NULL DEFAULT now(),
    status      text        NOT NULL CHECK (status IN ('stored', 'rejected', 'failed')),
    rows_stored integer     NOT NULL DEFAULT 0,
    errors      jsonb       NOT NULL DEFAULT '[]',
    warnings    jsonb       NOT NULL DEFAULT '[]'
);
