-- Connection tests (ADR-0059): an admin asks, a worker that may serve the
-- resource claims it, and the outcome is one of a fixed set. Short-lived:
-- the audit trail is the record. (0033 is taken by the multi-cloud branch.)
CREATE TABLE connection_tests (
    id             UUID        PRIMARY KEY,
    resource       TEXT        NOT NULL,
    policy_version BIGINT      NOT NULL,
    requested_by   TEXT        NOT NULL,
    requested_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    worker_id      TEXT,
    claimed_at     TIMESTAMPTZ,
    outcome        TEXT,
    finished_at    TIMESTAMPTZ
);
CREATE INDEX connection_tests_resource ON connection_tests (resource, requested_at DESC);
CREATE INDEX connection_tests_waiting ON connection_tests (requested_at) WHERE claimed_at IS NULL;
