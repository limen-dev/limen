-- One console session per login and web app (ADR-0062), instead of one per request: the
-- request names the session it belongs to. Null on rows from before this,
-- whose session has the request's own id.
ALTER TABLE web_requests ADD COLUMN web_session UUID;
CREATE INDEX web_requests_web_session ON web_requests (web_session, at) WHERE web_session IS NOT NULL;

-- Nothing looks a request up by the ids of its events.
ALTER TABLE web_requests DROP CONSTRAINT web_requests_request_event_id_key;
ALTER TABLE web_requests DROP CONSTRAINT web_requests_response_event_id_key;
