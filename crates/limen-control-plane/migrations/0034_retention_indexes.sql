-- The housekeeping job deletes rows older than 30 days from these tables
-- every minute. Their only indexes on `at` were partial (errors, 5xx) or led
-- by another column, so each run read the whole table.
CREATE INDEX db_statements_at ON db_statements (at);
CREATE INDEX web_requests_at ON web_requests (at);
