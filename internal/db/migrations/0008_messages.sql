-- 0008_messages: messages between people, in groups and for everyone, and announcements (DESIGN §8b).

-- ---------- 1. message keys ----------
-- The keys a person's browser made. The public halves are kept for good (they verify old messages);
-- bundle_enc holds the private halves, encrypted in the browser with the message password and with the
-- recovery key, and then with the field KEK. It is NULL once the keys were replaced or the account is gone.
-- user_id has no foreign key on purpose: the id is part of what the keys sign.
CREATE TABLE chat_identities (id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL, dh_public BLOB NOT NULL, sig_public BLOB NOT NULL,
  bundle_enc TEXT, created_at INTEGER NOT NULL, retired_at INTEGER,
  CHECK (length(dh_public) = 65 AND length(sig_public) = 65),
  CHECK ((retired_at IS NULL) = (bundle_enc IS NOT NULL)));
CREATE UNIQUE INDEX chat_identities_active ON chat_identities(user_id) WHERE retired_at IS NULL;
CREATE INDEX chat_identities_user ON chat_identities(user_id);

-- ---------- 2. conversations ----------
-- public: everyone in the public workspace; group: the members of a group; direct: two people
-- (user_a < user_b; NULL once that account is gone).
CREATE TABLE chat_conversations (id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('public','group','direct')),
  group_id TEXT UNIQUE REFERENCES groups(id) ON DELETE CASCADE,
  user_a TEXT REFERENCES users(id) ON DELETE SET NULL,
  user_b TEXT REFERENCES users(id) ON DELETE SET NULL,
  started_by TEXT, created_at INTEGER NOT NULL, last_seq INTEGER NOT NULL DEFAULT 0, last_at INTEGER,
  CHECK ((kind = 'direct') = (group_id IS NULL)),
  CHECK (kind = 'direct' OR (user_a IS NULL AND user_b IS NULL)),
  CHECK (user_a IS NULL OR user_b IS NULL OR user_a < user_b));
CREATE UNIQUE INDEX chat_conversations_pair ON chat_conversations(user_a, user_b) WHERE user_a IS NOT NULL AND user_b IS NOT NULL;
CREATE INDEX chat_conversations_a ON chat_conversations(user_a) WHERE user_a IS NOT NULL;
CREATE INDEX chat_conversations_b ON chat_conversations(user_b) WHERE user_b IS NOT NULL;

-- Every group has one conversation, with the random part of the group's id.
INSERT INTO chat_conversations (id, kind, group_id, created_at)
  SELECT 'cnv_' || substr(id, 5), CASE everyone WHEN 1 THEN 'public' ELSE 'group' END, id, created_at FROM groups;
CREATE TRIGGER groups_conversation AFTER INSERT ON groups BEGIN
  INSERT INTO chat_conversations (id, kind, group_id, created_at)
    VALUES ('cnv_' || substr(NEW.id, 5), CASE NEW.everyone WHEN 1 THEN 'public' ELSE 'group' END, NEW.id, NEW.created_at); END;

-- ---------- 3. keys of a conversation ----------
-- One random key per epoch (n = 1, 2, …), sealed to the message keys of every member by the browser
-- that made it. A new epoch starts when the members or their keys change.
CREATE TABLE chat_epochs (conversation_id TEXT NOT NULL REFERENCES chat_conversations(id) ON DELETE CASCADE,
  n INTEGER NOT NULL CHECK (n > 0), creator TEXT NOT NULL REFERENCES chat_identities(id),
  commitment BLOB NOT NULL, signature BLOB NOT NULL, created_at INTEGER NOT NULL,
  PRIMARY KEY (conversation_id, n)) WITHOUT ROWID;
CREATE INDEX chat_epochs_creator ON chat_epochs(creator);
CREATE TABLE chat_epoch_keys (conversation_id TEXT NOT NULL, n INTEGER NOT NULL,
  identity_id TEXT NOT NULL REFERENCES chat_identities(id), sealed BLOB NOT NULL,
  PRIMARY KEY (conversation_id, n, identity_id),
  FOREIGN KEY (conversation_id, n) REFERENCES chat_epochs(conversation_id, n) ON DELETE CASCADE) WITHOUT ROWID;
CREATE INDEX chat_epoch_keys_identity ON chat_epoch_keys(identity_id);

-- ---------- 4. messages ----------
-- Group and direct: ciphertext + signature (made in the browser; the server cannot read them).
-- Public: body_enc, sealed by the server. A deleted message keeps its place without its content.
CREATE TABLE chat_messages (id TEXT PRIMARY KEY,
  conversation_id TEXT NOT NULL REFERENCES chat_conversations(id) ON DELETE CASCADE,
  seq INTEGER NOT NULL, sender_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  client_id TEXT NOT NULL, epoch INTEGER, identity_id TEXT REFERENCES chat_identities(id),
  ciphertext BLOB, signature BLOB, body_enc TEXT, size INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, deleted_at INTEGER, deleted_by TEXT,
  CHECK (deleted_at IS NULL OR (ciphertext IS NULL AND signature IS NULL AND body_enc IS NULL)));
CREATE UNIQUE INDEX chat_messages_seq ON chat_messages(conversation_id, seq);
CREATE UNIQUE INDEX chat_messages_client ON chat_messages(conversation_id, client_id);
CREATE INDEX chat_messages_sender ON chat_messages(sender_id, size) WHERE sender_id IS NOT NULL;
CREATE INDEX chat_messages_at ON chat_messages(created_at);
CREATE INDEX chat_messages_identity ON chat_messages(identity_id) WHERE identity_id IS NOT NULL;

-- How far somebody has read a conversation, and whether it is muted for them.
CREATE TABLE chat_reads (conversation_id TEXT NOT NULL REFERENCES chat_conversations(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  seq INTEGER NOT NULL DEFAULT 0, muted INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (conversation_id, user_id)) WITHOUT ROWID;
CREATE INDEX chat_reads_user ON chat_reads(user_id);

-- Deleting an account: its private keys go, the public ones stay for the messages it signed. A direct
-- conversation goes with the second of its two people.
CREATE TRIGGER users_chat_delete BEFORE DELETE ON users BEGIN
  UPDATE chat_identities SET bundle_enc = NULL, retired_at = CAST(unixepoch('subsec') * 1000 AS INTEGER)
    WHERE user_id = OLD.id AND retired_at IS NULL;
  DELETE FROM chat_conversations WHERE kind = 'direct'
    AND ((user_a = OLD.id AND user_b IS NULL) OR (user_b = OLD.id AND user_a IS NULL)); END;

-- ---------- 5. announcements ----------
-- group_id NULL: for every account. content_enc is the title and the text, sealed by the server.
CREATE TABLE announcements (id TEXT PRIMARY KEY,
  group_id TEXT REFERENCES groups(id) ON DELETE CASCADE,
  author_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  content_enc TEXT NOT NULL, important INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, updated_at INTEGER, expires_at INTEGER);
CREATE INDEX announcements_group ON announcements(group_id);
CREATE INDEX announcements_author ON announcements(author_id) WHERE author_id IS NOT NULL;
CREATE TABLE announcement_reads (announcement_id TEXT NOT NULL REFERENCES announcements(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, read_at INTEGER NOT NULL,
  PRIMARY KEY (announcement_id, user_id)) WITHOUT ROWID;
CREATE INDEX announcement_reads_user ON announcement_reads(user_id);
