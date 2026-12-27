package backup

import (
	"context"
	"fmt"
	"slices"

	"fileparcel/internal/core"
	"fileparcel/internal/db"
)

// A password lock (DESIGN §7.9) empties the server's own copy of the keys of
// what it covers. A backup from before that still holds them: a full backup
// with the content, a metadata backup for the content that is on the disk.
// Whoever can restore such a backup gets past the password, so the list of
// backups says which ones they are.

// markUnlocked fills in HoldsUnlocked: a backup holds the key of a stored
// version that only a password opens now when it was made after the version
// or its content came to the server (a copy is younger than the content it
// shares, re-encrypted content is younger than its version) and before that
// was locked. The locked versions are read once for the whole list.
func (s *Service) markUnlocked(ctx context.Context, list ...*core.Backup) error {
	var newest *int64
	if err := s.env.DB.QueryRow(ctx, `SELECT max(locked_at) FROM blobs WHERE locked_at IS NOT NULL`).Scan(&newest); err != nil {
		return fmt.Errorf("backup: locked files: %w", err)
	}
	if newest == nil {
		return nil
	}
	var open []*core.Backup // not known yet
	oldest := *newest
	for _, b := range list {
		if at := db.Ms(b.CreatedAt); b.State == core.BackupReady && at < *newest {
			open = append(open, b)
			oldest = min(oldest, at)
		}
	}
	if len(open) == 0 {
		return nil
	}
	rows, err := s.env.DB.Query(ctx, `SELECT b.locked_at, min(v.created_at, b.created_at) FROM blobs b
		JOIN file_versions v ON v.blob_id = b.id WHERE b.locked_at > ?`, oldest)
	if err != nil {
		return fmt.Errorf("backup: locked files: %w", err)
	}
	defer rows.Close()
	for len(open) > 0 && rows.Next() {
		var locked, stored int64
		if err := rows.Scan(&locked, &stored); err != nil {
			return fmt.Errorf("backup: locked files: %w", err)
		}
		open = slices.DeleteFunc(open, func(b *core.Backup) bool {
			at := db.Ms(b.CreatedAt)
			b.HoldsUnlocked = stored <= at && at < locked
			return b.HoldsUnlocked
		})
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("backup: locked files: %w", err)
	}
	return nil
}
