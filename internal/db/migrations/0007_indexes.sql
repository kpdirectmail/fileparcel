-- 0007_indexes: what got slower with every stored file (DESIGN §6), and names that differ only in case.

-- Deleting a stored file asks whether a thumbnail or an upload still uses it, and SQLite itself looks for
-- the rows that point at it. Without these each deletion read both tables from start to end.
CREATE INDEX nodes_thumb ON nodes(thumb_blob_id) WHERE thumb_blob_id IS NOT NULL;
CREATE INDEX upload_files_blob ON upload_files(blob_id) WHERE blob_id IS NOT NULL;

-- One page of a folder by name, folders first, without sorting the whole folder.
CREATE INDEX nodes_listing ON nodes(parent_id, (kind = 'file'), name_key, id) WHERE trashed_at IS NULL;

-- rel_path as names are compared (names.Key): two entries of one upload that only differ in case or in
-- how an accent is written are the same name here, and the second must not replace the first.
ALTER TABLE upload_files ADD COLUMN rel_key TEXT;
CREATE INDEX upload_files_key ON upload_files(batch_id, rel_key) WHERE rel_key IS NOT NULL;
