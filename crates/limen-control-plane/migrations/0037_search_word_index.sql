-- Search (ADR-0062) never used the word index: a word search must find `passwd` in
-- `/etc/passwd`, which a tsvector can't, so the trigram index does the work.
-- The columns stay for now, empty for new rows, because a replica from before
-- this migration still names them in its query. A later release drops them.
DROP INDEX audit_search_tsv;
DROP INDEX recording_text_tsv;
ALTER TABLE audit_search ALTER COLUMN tsv DROP EXPRESSION;
ALTER TABLE recording_text ALTER COLUMN tsv DROP EXPRESSION;
