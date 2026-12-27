-- 0005_locks_public_quota: five additions (DESIGN §6b, §6c, §7.9, §8.1).
--   1. Uploads to group folders count toward the storage limit of the person who uploaded them.
--   2. The public workspace: one built-in group every account belongs to, with access per role.
--   3. Password locks on files and folders (real encryption: the server cannot open them alone).
--   4. A lifetime limit on how many files and folders one file request takes.
--   5. Links remember whether they needed the administrators' access to all files.

-- ---------- 1. who pays for a version ----------
-- In a personal space the owner pays for everything (spaces.used_bytes). In a group space the
-- uploader does: file_versions.charged_to names them and users.shared_used_bytes is their total,
-- kept by triggers so that every path (purge, cascade, restore) stays correct.
ALTER TABLE file_versions ADD COLUMN charged_to TEXT REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE users ADD COLUMN shared_used_bytes INTEGER NOT NULL DEFAULT 0;

UPDATE file_versions SET charged_to = created_by WHERE created_by IS NOT NULL AND node_id IN
  (SELECT n.id FROM nodes n JOIN spaces s ON s.id = n.space_id WHERE s.kind = 'group');
UPDATE users SET shared_used_bytes = COALESCE((SELECT SUM(v.size) FROM file_versions v WHERE v.charged_to = users.id), 0);
CREATE INDEX versions_charged ON file_versions(charged_to) WHERE charged_to IS NOT NULL;

CREATE TRIGGER versions_charge_ai AFTER INSERT ON file_versions WHEN NEW.charged_to IS NOT NULL BEGIN
  UPDATE users SET shared_used_bytes = shared_used_bytes + NEW.size WHERE id = NEW.charged_to; END;
CREATE TRIGGER versions_charge_ad AFTER DELETE ON file_versions WHEN OLD.charged_to IS NOT NULL BEGIN
  UPDATE users SET shared_used_bytes = MAX(0, shared_used_bytes - OLD.size) WHERE id = OLD.charged_to; END;
CREATE TRIGGER versions_charge_au AFTER UPDATE OF charged_to, size ON file_versions
WHEN OLD.charged_to IS NOT NEW.charged_to OR OLD.size <> NEW.size BEGIN
  UPDATE users SET shared_used_bytes = MAX(0, shared_used_bytes - OLD.size) WHERE id = OLD.charged_to;
  UPDATE users SET shared_used_bytes = shared_used_bytes + NEW.size WHERE id = NEW.charged_to; END;

-- ---------- 2. public workspace ----------
-- groups.everyone marks the one group all accounts are in. The server creates it (ids come from Go).
ALTER TABLE groups ADD COLUMN everyone INTEGER NOT NULL DEFAULT 0 CHECK (everyone IN (0, 1));
CREATE UNIQUE INDEX groups_everyone ON groups(everyone) WHERE everyone = 1;

-- What each role may do there. role is a built-in role or the id of a custom role; a custom role
-- without a row gets what its base role gets. Owners and admins always manage.
CREATE TABLE workspace_access (role TEXT PRIMARY KEY,
  access TEXT NOT NULL CHECK (access IN ('none','view','edit','manage')),
  updated_at INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
INSERT INTO workspace_access (role, access) VALUES ('owner','manage'), ('admin','manage'), ('member','edit'), ('guest','view');
CREATE TRIGGER roles_delete_workspace_access AFTER DELETE ON roles
BEGIN DELETE FROM workspace_access WHERE role = OLD.id; END;

-- role 'viewer' exists only here (source 'everyone'). Readers rank manager > member > viewer.
DROP VIEW effective_group_members;
CREATE VIEW effective_group_members (group_id, user_id, role, source, via_role_id) AS
  SELECT m.group_id, m.user_id, m.role, 'direct', NULL FROM group_members m
  UNION ALL
  SELECT rg.group_id, u.id, rg.member_role, 'role', rg.role_id
  FROM role_groups rg JOIN users u ON u.role_id = rg.role_id
  UNION ALL
  SELECT g.id, u.id, CASE a.access WHEN 'manage' THEN 'manager' WHEN 'edit' THEN 'member' ELSE 'viewer' END, 'everyone', NULL
  FROM groups g JOIN users u JOIN workspace_access a
    ON a.role = COALESCE((SELECT x.role FROM workspace_access x WHERE x.role = u.role_id), u.role)
  WHERE g.everyone = 1 AND a.access <> 'none';

-- ---------- 3. password locks ----------
-- A lock covers one node and everything below it (locks never nest). Its private key is sealed with a
-- key derived from the password and then with the field KEK; the public key lets the server add files.
CREATE TABLE node_locks (id TEXT PRIMARY KEY,
  node_id TEXT NOT NULL UNIQUE REFERENCES nodes(id) ON DELETE CASCADE,
  public_key BLOB NOT NULL, kdf TEXT NOT NULL, private_key_enc TEXT NOT NULL,
  hint TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL);
-- nodes.lock_id is the lock covering a node (code-maintained, like version_id); no FK, so that
-- deleting a lock's node never cascades sideways.
ALTER TABLE nodes ADD COLUMN lock_id TEXT;
CREATE INDEX nodes_lock ON nodes(lock_id) WHERE lock_id IS NOT NULL;

-- The data key of a blob, sealed to a lock's public key. blobs.wrapped_dek is the empty blob while
-- only locked files use the blob: the server then has no way to read it without the password.
CREATE TABLE blob_locks (
  blob_id TEXT NOT NULL REFERENCES blobs(id) ON DELETE CASCADE,
  lock_id TEXT NOT NULL REFERENCES node_locks(id) ON DELETE CASCADE,
  sealed_key BLOB NOT NULL, PRIMARY KEY (blob_id, lock_id)) WITHOUT ROWID;
CREATE INDEX blob_locks_lock ON blob_locks(lock_id);

-- The free space of a database that held files before may still hold old copies of their keys: the
-- server rewrites the file once, a minute after it started (db.VacuumIfDue), so that none is left.
INSERT INTO meta (key, value) SELECT 'db.vacuum_due', '1' WHERE EXISTS (SELECT 1 FROM blobs);

-- ---------- 4. file requests ----------
-- Files, folders and uploads one file request has taken so far (uploads.MaxEntriesPerShare). Empty
-- files and folders pass every size limit, so they need a count of their own.
ALTER TABLE shares ADD COLUMN upload_entries INTEGER NOT NULL DEFAULT 0;

-- ---------- 5. links made by administrators ----------
-- A link works while its creator has access to the item. For administrators that includes access to
-- everyone's files (auth.admin_can_access_files) only when the link was made with it: turning the
-- setting on must not revive a link that ended when they left a group. Links that worked that way
-- already keep working.
ALTER TABLE shares ADD COLUMN via_admin INTEGER NOT NULL DEFAULT 0 CHECK (via_admin IN (0, 1));
UPDATE shares SET via_admin = 1 WHERE created_by IN (SELECT id FROM users WHERE role IN ('owner', 'admin'))
  AND EXISTS (SELECT 1 FROM settings WHERE key = 'auth.admin_can_access_files' AND value = 'true');
