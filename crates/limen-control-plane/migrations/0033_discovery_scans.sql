-- The last discovery scan of each document by each worker (ADR-0058), so an
-- admin can tell an empty account from one that refuses the worker.
CREATE TABLE discovery_scans (
    document   TEXT        NOT NULL,
    worker     TEXT        NOT NULL,
    scanned_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    found      INTEGER     NOT NULL,
    -- [{account, region, source, message}], as the worker reported them.
    errors     JSONB       NOT NULL,
    PRIMARY KEY (document, worker)
);
