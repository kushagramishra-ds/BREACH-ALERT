# Implementation contract

watch {id,user_id,email,verified_at}; exposure {watch_id,breach_name,first_seen_at}; alert idempotency key (watch_id,breach_name); failed scans never clear existing exposure state.

Validate inputs, enforce resource ownership, use opaque identifiers, keep secrets out of logs, and define bounded timeouts and retries. Persist UTC timestamps and distinguish fixture observation time from processing time.
