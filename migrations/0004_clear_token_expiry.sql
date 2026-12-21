-- Tokens never expire unless an expiry is asked for. Clear every expiry
-- that hasn't passed yet; tokens that already expired stay expired, so
-- upgrading never brings a dead credential back.
UPDATE machine_tokens SET expires_at = NULL
WHERE expires_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now');
