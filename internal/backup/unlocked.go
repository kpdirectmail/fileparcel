package backup

import (
	"context"
	"fmt"

	"fileparcel/internal/core"
	"fileparcel/internal/db"
)

// A password lock (DESIGN §7.9) empties the server's own copy of the keys of
// what it covers. A backup from before that still holds them: a full backup
// with the content, a metadata backup for the content that is on the disk.
// Whoever can restore such a backup gets past the password, so the list of
// backups says which ones they are.

// holdsUnlocked is the SQL condition that a backup made at ? (twice) holds
// the key of a stored version which only a password opens now.
const holdsUnlocked = `EXISTS (SELECT 1 FROM blobs b JOIN file_versions v ON v.blob_id = b.id
	WHERE b.locked_at > ? AND v.created_at <= ?)`

// markUnlocked fills in HoldsUnlocked.
func (s *Service) markUnlocked(ctx context.Context, list ...*core.Backup) error {
	var newest *int64
	if err := s.env.DB.QueryRow(ctx, `SELECT max(locked_at) FROM blobs WHERE locked_at IS NOT NULL`).Scan(&newest); err != nil {
		return fmt.Errorf("backup: locked files: %w", err)
	}
	if newest == nil {
		return nil
	}
	for _, b := range list {
		at := db.Ms(b.CreatedAt)
		if b.State != core.BackupReady || at >= *newest {
			continue
		}
		if err := s.env.DB.QueryRow(ctx, `SELECT `+holdsUnlocked, at, at).Scan(&b.HoldsUnlocked); err != nil {
			return fmt.Errorf("backup: locked files: %w", err)
		}
	}
	return nil
}
