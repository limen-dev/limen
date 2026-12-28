-- Every sessions list is newest first by this expression. Without an index a
-- page of 25 sorts the whole table.
CREATE INDEX sessions_newest ON sessions (COALESCE(started_at, ended_at) DESC, session_id DESC);
-- When a resource was last used, and its own list of sessions.
CREATE INDEX sessions_resource ON sessions (resource, started_at DESC);
