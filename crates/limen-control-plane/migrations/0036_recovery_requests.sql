-- `limen-control-plane unlock-user` (ADR-0061): a request made on the server,
-- which a running replica carries out, so the audit event goes through its
-- spool. One that nobody took within ten minutes is never carried out.
CREATE TABLE recovery_requests (
    id           UUID        PRIMARY KEY,
    username     TEXT        NOT NULL,
    reason       TEXT        NOT NULL,
    requested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    done_at      TIMESTAMPTZ,
    -- unlocked, not_locked, or what went wrong.
    outcome      TEXT
);
