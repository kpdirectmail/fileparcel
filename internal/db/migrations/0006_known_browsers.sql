-- 0006_known_browsers: three additions (DESIGN §7.9, §10.6).
--   1. Browsers that signed in over the public address, so that strangers cannot keep them out.
--   2. Names of deleted items that were in a locked folder stay hidden in the audit log.
--   3. Since when a stored file is locked, to tell which backups still hold a readable copy.

-- ---------- 1. known browsers ----------
-- Whoever knows a username can use up the wrong passwords an account may make over Tailscale Funnel.
-- A browser that completed a sign-in there has an allowance of its own. The table stores SHA-256 of
-- the cookie; it opens nothing, it only says which allowance a guess counts against.
CREATE TABLE known_browsers (id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash BLOB NOT NULL, created_at INTEGER NOT NULL, last_used_at INTEGER NOT NULL,
  UNIQUE (user_id, token_hash));
CREATE INDEX known_browsers_token ON known_browsers(token_hash);

-- ---------- 2. names in locked folders ----------
-- The audit log hides the names of what is in a locked folder (nodes.lock_id). When such an item is
-- deleted for good its row is gone, so its id and those of its links are kept here until the audit
-- log has forgotten them too.
CREATE TABLE hidden_names (id TEXT PRIMARY KEY, deleted_at INTEGER NOT NULL) WITHOUT ROWID;
CREATE INDEX hidden_names_at ON hidden_names(deleted_at);
CREATE TRIGGER nodes_hide_locked_name BEFORE DELETE ON nodes
WHEN OLD.lock_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM node_locks l WHERE l.node_id = OLD.id) BEGIN
  INSERT OR IGNORE INTO hidden_names (id, deleted_at)
    SELECT OLD.id, CAST(unixepoch('subsec') * 1000 AS INTEGER)
    UNION ALL SELECT s.id, CAST(unixepoch('subsec') * 1000 AS INTEGER) FROM shares s WHERE s.node_id = OLD.id; END;

-- ---------- 3. since when only a password opens a blob ----------
-- Set when blobs.wrapped_dek is emptied, NULL while the server can open the blob by itself. A backup
-- made before that time holds a key the server can use.
ALTER TABLE blobs ADD COLUMN locked_at INTEGER;
UPDATE blobs SET locked_at = (SELECT MAX(l.created_at) FROM blob_locks bl JOIN node_locks l ON l.id = bl.lock_id WHERE bl.blob_id = blobs.id)
  WHERE length(wrapped_dek) = 0;
CREATE INDEX blobs_locked ON blobs(locked_at) WHERE locked_at IS NOT NULL;
