package core

import "time"

// Home screen (DESIGN §8c).

// HomePage is GET /home: what the administrators chose for the home screen,
// and the caller's notifications.
type HomePage struct {
	Title     string       `json:"title"`     // "" = the app greets the person
	Message   string       `json:"message"`   // plain text, "" = none
	Sections  []string     `json:"sections"`  // blocks of the page, in this order
	Functions []string     `json:"functions"` // tiles of the functions block, in this order
	Notices   []HomeNotice `json:"notices"`   // newest first
}

// Kinds of HomeNotice.
const (
	NoticeUpload        = "upload"         // files arrived through a link or file request of the caller
	NoticeLinkPassword  = "link_password"  // wrong passwords were tried on a link of the caller
	NoticeShared        = "shared"         // somebody shared an item with the caller
	NoticeLockout       = "lockout"        // the account was locked after failed sign-ins
	NoticePasswordReset = "password_reset" // somebody else set a new password for the account
	NoticeMFAReset      = "mfa_reset"      // somebody else removed its second factors
	NoticePasskey       = "passkey"        // a passkey was added
	NoticeToken         = "token"          // an API token was made

	// Other changes to how the caller signs in, made from one of their own
	// sessions: they show when it was somebody else who sat there.
	NoticePasswordChanged = "password_changed"
	NoticePasskeyRemoved  = "passkey_removed"
	NoticeTOTPAdded       = "totp_added"
	NoticeTOTPRemoved     = "totp_removed"
	NoticeRecoveryCodes   = "recovery_codes" // a new set of recovery codes
	NoticeMessageKeys     = "message_keys"   // the keys for private messages were replaced
)

// HomeNotice is one notification of the home screen. It holds facts, not
// text: the app words them.
type HomeNotice struct {
	ID    string    `json:"id"`
	Kind  string    `json:"kind"`
	At    time.Time `json:"at"`              // the latest, when Count > 1
	Count int64     `json:"count,omitempty"` // link_password, lockout: how often
	Who   string    `json:"who,omitempty"`   // upload: the name the visitor gave; shared: the person
	Name  string    `json:"name,omitempty"`  // passkey, token
	Files int64     `json:"files,omitempty"` // upload
	Bytes int64     `json:"bytes,omitempty"` // upload
	Role  string    `json:"role,omitempty"`  // shared: viewer, editor or manager

	ShareKind  string `json:"share_kind,omitempty"`  // upload, link_password: link or request
	ShareTitle string `json:"share_title,omitempty"` // its title
	// NodeID is what the link leads to, or the shared item ("" with NoAccess).
	NodeID     string `json:"node_id,omitempty"`
	NodeKind   string `json:"node_kind,omitempty"`
	NodeName   string `json:"node_name,omitempty"`
	NameHidden bool   `json:"name_hidden,omitempty"` // the item is in a locked folder
	NoAccess   bool   `json:"no_access,omitempty"`   // the caller may not see the item any more
}

// SharedItem is an item somebody gave the caller access to, and when.
type SharedItem struct {
	GrantID string
	At      time.Time
	By      string // display name, else username; "" when unknown
	Role    string
	Node    Node
}
