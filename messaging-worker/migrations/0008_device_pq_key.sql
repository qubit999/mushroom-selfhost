-- The X-Wing key id each device holds, so the inbox can tell whether every device on an identity
-- can open a post-quantum box (`deliver()` answers `classic_only` otherwise).
--
-- An id, never the key: friends get the key inside a message sealed under their pair key, so a
-- server can't swap it. NULL means classical (an old build, or an OS without X-Wing).
ALTER TABLE devices ADD COLUMN pq_key_id TEXT;
