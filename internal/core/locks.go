package core

import (
	"context"
	"time"
)

// Password locks on files and folders (DESIGN §7.9) and the access of each
// role to the public workspace (DESIGN §6c).

// NodeLock describes the password lock covering a file or folder.
type NodeLock struct {
	ID string `json:"id"`
	// NodeID, NodeName and NodeKind name the item the password was put on: the
	// one asked about, or a folder above it.
	NodeID    string    `json:"node_id"`
	NodeName  string    `json:"node_name"`
	NodeKind  string    `json:"node_kind"`
	Hint      string    `json:"hint,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	CreatedBy string    `json:"created_by,omitempty"`
	// Open says whether this session has entered the password; it closes by
	// itself at OpenUntil unless the content is used before.
	Open      bool       `json:"open"`
	OpenUntil *time.Time `json:"open_until,omitempty"`
	// OlderBackups counts the backups of this server that were made before
	// the password was set and can still open the content without it
	// (NodeLock only).
	OlderBackups int `json:"older_backups,omitempty"`
}

// LockInput sets a password (POST /nodes/{id}/lock).
type LockInput struct {
	Password Secret `json:"password"`
	Hint     string `json:"hint,omitempty"`
}

// LockUpdate changes the password and/or the hint (PATCH /nodes/{id}/lock).
type LockUpdate struct {
	Password    Secret  `json:"password"` // the current one
	NewPassword Secret  `json:"new_password,omitempty"`
	Hint        *string `json:"hint,omitempty"`
}

// LockPassword carries the password that opens or removes a lock.
type LockPassword struct {
	Password Secret `json:"password"`
}

// FileLocks manages password locks. The files service implements it.
type FileLocks interface {
	// NodeLock returns the lock covering id (PermView; ErrNotFound when none).
	NodeLock(ctx context.Context, p *Principal, id string) (*NodeLock, error)
	// SetNodeLock puts a password on id and opens it for p. Setting, changing
	// and removing one takes what deleting the content for good takes: the
	// owner in a personal space, PermManage in a group space (Node.CanLock).
	SetNodeLock(ctx context.Context, p *Principal, id string, in LockInput) (*Node, error)
	// OpenNodeLock opens the lock covering id for p's session (PermView + password).
	OpenNodeLock(ctx context.Context, p *Principal, id string, password string) (*NodeLock, error)
	// CloseNodeLock forgets the password entered in p's session.
	CloseNodeLock(ctx context.Context, p *Principal, id string) error
	// UpdateNodeLock changes the password and/or the hint (CanLock + password).
	UpdateNodeLock(ctx context.Context, p *Principal, id string, in LockUpdate) (*NodeLock, error)
	// RemoveNodeLock makes the item an ordinary one again (CanLock + password).
	RemoveNodeLock(ctx context.Context, p *Principal, id string, password string) (*Node, error)
	// ForgetLocks closes every lock p's session has opened (sign-out).
	ForgetLocks(p *Principal)
}

// LockSweeper is implemented by the files service. SweepLocks finishes the
// locks of files whose last unlocked copy was deleted with an account or a
// group, and returns how many blobs that concerned.
type LockSweeper interface {
	SweepLocks(ctx context.Context) (int, error)
}

// KeyedBlobStore is implemented by blob stores that can open a blob with a
// data key supplied by the caller: blobs that only locked files use have none
// the server could unwrap.
type KeyedBlobStore interface {
	OpenWithKey(ctx context.Context, blobID string, dek []byte) (BlobReader, error)
}

// DEKWrapper is implemented by Keys services that can wrap an existing data
// key again (removing a password lock).
type DEKWrapper interface {
	WrapDEK(blobID, dek []byte) (wrapped []byte, kekID string, err error)
}

// Access levels of the public workspace (workspace_access.access).
const (
	WorkspaceNone   = "none"
	WorkspaceView   = "view"
	WorkspaceEdit   = "edit"
	WorkspaceManage = "manage"
)

// WorkspaceAccess is what one role may do in the public workspace
// (GET /admin/workspace). Owners and admins always manage it.
type WorkspaceAccess struct {
	Role   string `json:"role"` // built-in role or the id of a custom role
	Name   string `json:"name"`
	Base   string `json:"base,omitempty"` // custom roles: the base role
	Access string `json:"access"`         // effective: none | view | edit | manage
	// Inherited is true for a custom role that has no setting of its own and
	// gets what its base role gets.
	Inherited bool `json:"inherited,omitempty"`
	Fixed     bool `json:"fixed,omitempty"` // owner and admin: cannot be changed
}

// Workspace is the public workspace with its access rules.
type Workspace struct {
	Group  Group             `json:"group"`
	Access []WorkspaceAccess `json:"access"`
}

// WorkspaceInput changes the access of roles (PUT /admin/workspace): role →
// none | view | edit | manage, or "" to make a custom role follow its base.
type WorkspaceInput struct {
	Access map[string]string `json:"access"`
}
