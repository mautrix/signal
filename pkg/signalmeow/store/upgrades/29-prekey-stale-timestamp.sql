-- v29 (compatible with v13+): Add stale timestamp to prekey tables
ALTER TABLE signalmeow_pre_keys ADD COLUMN stale_timestamp BIGINT;
ALTER TABLE signalmeow_kyber_pre_keys ADD COLUMN stale_timestamp BIGINT;
