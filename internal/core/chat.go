package core

import (
	"context"
	"time"
)

// Messages and announcements (DESIGN §8b).
//
// Messages between two people and in groups are encrypted and signed in the
// browser: the server stores ciphertext, hands it to the members and checks
// signatures, but cannot read it. The public conversation and announcements
// are sealed by the server like every other secret it has to show again.

// Kinds of conversation.
const (
	ChatPublic = "public" // everyone in the public workspace
	ChatGroup  = "group"  // the members of a group
	ChatDirect = "direct" // two people
)

// What somebody may do in a conversation.
const (
	ChatRead     = "read"     // read only (view access in the public workspace)
	ChatWrite    = "write"    // also write
	ChatModerate = "moderate" // also delete other people's messages
)

// ChatIdentity is the public half of a person's message keys: P-256 points
// (uncompressed, base64) for sealing keys to them (DH) and for checking what
// they signed (Sig). The id is derived from the account and both keys.
type ChatIdentity struct {
	ID        string     `json:"id"` // mky_…
	UserID    string     `json:"user_id"`
	Name      string     `json:"name,omitempty"` // whose they are; only in ChatMessages, and not for a deleted account
	DH        []byte     `json:"dh"`
	Sig       []byte     `json:"sig"`
	CreatedAt time.Time  `json:"created_at"`
	RetiredAt *time.Time `json:"retired_at,omitempty"` // replaced, or the account was deleted
}

// ChatKDF are the parameters that turn a message password into keys
// (PBKDF2-HMAC-SHA-256, in the browser).
type ChatKDF struct {
	Salt       []byte `json:"salt"`
	Iterations int    `json:"iterations"`
}

// ChatLockInput is one way to open the private keys: what the browser
// encrypted with a password or the recovery key, and the proof that shows the
// server the same secret later (ChatUnlockInput).
type ChatLockInput struct {
	KDF     *ChatKDF `json:"kdf,omitempty"` // password only
	Proof   []byte   `json:"proof"`         // 32 bytes
	Wrapped []byte   `json:"wrapped"`
}

// ChatIdentityInput stores new message keys (POST /chat/identity). Replace
// names the keys they replace ("" = the account has none yet).
type ChatIdentityInput struct {
	ID       string        `json:"id"`
	DH       []byte        `json:"dh"`
	Sig      []byte        `json:"sig"`
	Password ChatLockInput `json:"password"`
	Recovery ChatLockInput `json:"recovery"`
	Replace  string        `json:"replace,omitempty"`
}

// Ways to open the private keys.
const (
	ChatUnlockPassword = "password"
	ChatUnlockRecovery = "recovery"
)

// ChatUnlockInput asks for the encrypted private keys (POST /chat/identity/unlock).
type ChatUnlockInput struct {
	With  string `json:"with"` // password | recovery
	Proof []byte `json:"proof"`
}

// ChatUnlocked are the encrypted private keys.
type ChatUnlocked struct {
	ID      string `json:"id"`
	Wrapped []byte `json:"wrapped"`
}

// ChatLocksInput sets another message password, another recovery key or both
// (PATCH /chat/identity); With and Proof show the current password or the
// recovery key.
type ChatLocksInput struct {
	With     string         `json:"with"`
	Proof    []byte         `json:"proof"`
	Password *ChatLockInput `json:"password,omitempty"`
	Recovery *ChatLockInput `json:"recovery,omitempty"`
}

// ChatState is GET /chat.
type ChatState struct {
	Identity      *ChatIdentity      `json:"identity"` // null: no message keys yet
	KDF           *ChatKDF           `json:"kdf,omitempty"`
	Conversations []ChatConversation `json:"conversations"`
	Unread        int64              `json:"unread"` // without muted conversations
}

// ChatConversation is a conversation as one of its members sees it.
type ChatConversation struct {
	ID        string     `json:"id"`
	Kind      string     `json:"kind"`
	Name      string     `json:"name"` // of the group, or of the other person
	GroupID   string     `json:"group_id,omitempty"`
	Partner   *UserRef   `json:"partner,omitempty"` // direct; absent once that account is gone
	Access    string     `json:"access"`            // read | write | moderate
	Encrypted bool       `json:"encrypted"`         // end to end (group and direct)
	LastSeq   int64      `json:"last_seq"`
	LastAt    *time.Time `json:"last_at,omitempty"`
	ReadSeq   int64      `json:"read_seq"`
	Unread    int64      `json:"unread"`
	Muted     bool       `json:"muted"`
}

// ChatMember is a member of a conversation. Identity is absent until the
// person has set up message keys; until then nothing can be sealed to them.
type ChatMember struct {
	UserRef
	Role     string        `json:"role"` // read | write | moderate
	Identity *ChatIdentity `json:"identity,omitempty"`
}

// ChatDetail is GET /chat/conversations/{id}.
type ChatDetail struct {
	ChatConversation
	// Members of an encrypted conversation; empty for the public one.
	Members []ChatMember `json:"members"`
	// Epoch is the newest key of the conversation (absent: none yet); it may
	// be used for sending while its recipients are exactly the members' keys.
	Epoch *ChatEpoch `json:"epoch,omitempty"`
}

// ChatEpoch is one key of a conversation. Key is the caller's sealed copy
// (absent when it was made before they could read along).
type ChatEpoch struct {
	N          int64     `json:"n"`
	Creator    string    `json:"creator"`    // mky_…
	Recipients []string  `json:"recipients"` // mky_…, sorted
	Commitment []byte    `json:"commitment"`
	Signature  []byte    `json:"signature"`
	Key        []byte    `json:"key,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// ChatSealedKey is the key of an epoch, sealed to one member.
type ChatSealedKey struct {
	Identity string `json:"identity"`
	Sealed   []byte `json:"sealed"`
}

// ChatEpochInput starts a new key (POST /chat/conversations/{id}/epochs).
// Rekey asks for one although the current one fits the members, because the
// caller cannot open it.
type ChatEpochInput struct {
	N          int64           `json:"n"`
	Commitment []byte          `json:"commitment"`
	Signature  []byte          `json:"signature"`
	Keys       []ChatSealedKey `json:"keys"`
	Rekey      bool            `json:"rekey,omitempty"`
}

// ChatMessage is one message. Text is set in the public conversation;
// otherwise Epoch, Identity, Ciphertext and Signature are. A deleted message
// has none of them.
type ChatMessage struct {
	ID         string     `json:"id"`
	Seq        int64      `json:"seq"`
	ClientID   string     `json:"client_id"`
	Sender     *UserRef   `json:"sender,omitempty"` // absent: a former account
	Text       string     `json:"text,omitempty"`
	Epoch      int64      `json:"epoch,omitempty"`
	Identity   string     `json:"identity,omitempty"`
	Ciphertext []byte     `json:"ciphertext,omitempty"`
	Signature  []byte     `json:"signature,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	DeletedAt  *time.Time `json:"deleted_at,omitempty"`
}

// ChatMessageInput sends a message: Text in the public conversation, the
// other fields elsewhere. ClientID is chosen by the sender and makes a
// repeated request harmless.
type ChatMessageInput struct {
	ClientID   string `json:"client_id"`
	Text       string `json:"text,omitempty"`
	Epoch      int64  `json:"epoch,omitempty"`
	Ciphertext []byte `json:"ciphertext,omitempty"`
	Signature  []byte `json:"signature,omitempty"`
}

// ChatMessagesQuery selects messages before or after a sequence number (0 =
// the newest ones).
type ChatMessagesQuery struct {
	Before, After int64
	Limit         int
}

// ChatMessages is one page of messages, oldest first, with the keys it
// needs: the epochs the caller can open and the identities that signed, or
// that an epoch was sealed to although they are not in the conversation now.
type ChatMessages struct {
	Items      []ChatMessage  `json:"items"`
	Epochs     []ChatEpoch    `json:"epochs"`
	Identities []ChatIdentity `json:"identities"`
	// More: there are further messages in the direction that was asked for.
	More bool `json:"more"`
}

// ChatConversationInput changes what the caller keeps about a conversation.
type ChatConversationInput struct {
	ReadSeq *int64 `json:"read_seq,omitempty"`
	Muted   *bool  `json:"muted,omitempty"`
}

// ChatPerson is somebody the caller may write to.
type ChatPerson struct {
	UserRef
	Ready bool `json:"ready"` // has message keys
}

// ChatDirectInput is POST /chat/direct.
type ChatDirectInput struct {
	UserID string `json:"user_id"`
}

// IDsInput is POST /announcements/read.
type IDsInput struct {
	IDs []string `json:"ids"`
}

// Chat is messages between people, in groups and for everyone.
type Chat interface {
	// State lists the caller's conversations and message keys.
	State(ctx context.Context, p *Principal) (*ChatState, error)
	// People finds accounts the caller may start a conversation with.
	People(ctx context.Context, p *Principal, q string) ([]ChatPerson, error)
	// Direct returns the conversation with userID and starts it when needed.
	Direct(ctx context.Context, p *Principal, userID string) (*ChatConversation, error)
	// SetIdentity stores the caller's message keys; replacing some needs an
	// open step-up window.
	SetIdentity(ctx context.Context, p *Principal, in ChatIdentityInput) (*ChatIdentity, error)
	Unlock(ctx context.Context, p *Principal, in ChatUnlockInput) (*ChatUnlocked, error)
	ChangeLocks(ctx context.Context, p *Principal, in ChatLocksInput) error
	Conversation(ctx context.Context, p *Principal, id string) (*ChatDetail, error)
	Update(ctx context.Context, p *Principal, id string, in ChatConversationInput) (*ChatConversation, error)
	NewEpoch(ctx context.Context, p *Principal, id string, in ChatEpochInput) (*ChatEpoch, error)
	Messages(ctx context.Context, p *Principal, id string, q ChatMessagesQuery) (*ChatMessages, error)
	Send(ctx context.Context, p *Principal, id string, in ChatMessageInput) (*ChatMessage, error)
	DeleteMessage(ctx context.Context, p *Principal, messageID string) error
}

// Announcement is a notice for every account (GroupID "") or a group.
type Announcement struct {
	ID        string     `json:"id"`
	GroupID   string     `json:"group_id,omitempty"`
	GroupName string     `json:"group_name,omitempty"`
	Title     string     `json:"title"`
	Body      string     `json:"body"`
	Important bool       `json:"important"`
	Author    *UserRef   `json:"author,omitempty"` // absent: a former account, or the command line
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Read      bool       `json:"read"`
	CanEdit   bool       `json:"can_edit"`
}

// AnnouncementInput creates or changes an announcement. On a change, absent
// fields stay as they are; ClearExpiry removes the end date. GroupID counts
// only when creating.
type AnnouncementInput struct {
	GroupID     string     `json:"group_id,omitempty"`
	Title       *string    `json:"title,omitempty"`
	Body        *string    `json:"body,omitempty"`
	Important   *bool      `json:"important,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	ClearExpiry bool       `json:"clear_expiry,omitempty"`
}

// AnnouncementTarget is somewhere the caller may announce something
// (GroupID "" = every account).
type AnnouncementTarget struct {
	GroupID string `json:"group_id"`
	Name    string `json:"name"`
}

// AnnouncementQuery filters a list. All lists the announcements of every
// group, expired ones included (administrators only).
type AnnouncementQuery struct {
	PageReq
	All bool
}

// AnnouncementList is GET /announcements, newest first.
type AnnouncementList struct {
	Items      []Announcement       `json:"items"`
	NextCursor string               `json:"next_cursor,omitempty"`
	Unread     int64                `json:"unread"`
	Targets    []AnnouncementTarget `json:"targets"`
}

// Announcements are notices for everyone or a group.
type Announcements interface {
	ListAnnouncements(ctx context.Context, p *Principal, q AnnouncementQuery) (*AnnouncementList, error)
	CreateAnnouncement(ctx context.Context, p *Principal, in AnnouncementInput) (*Announcement, error)
	UpdateAnnouncement(ctx context.Context, p *Principal, id string, in AnnouncementInput) (*Announcement, error)
	DeleteAnnouncement(ctx context.Context, p *Principal, id string) error
	// ReadAnnouncements marks announcements as read by the caller.
	ReadAnnouncements(ctx context.Context, p *Principal, ids []string) error
}

// ChatEvent is the payload of the chat.* and announcement.* topics. It never
// holds content. Users are the accounts it is for (nil = every account);
// they are not part of what a client gets.
type ChatEvent struct {
	Conversation string   `json:"conversation,omitempty"`
	Kind         string   `json:"kind,omitempty"`
	Seq          int64    `json:"seq,omitempty"`
	Message      string   `json:"message,omitempty"` // chat.deleted
	Announcement string   `json:"announcement,omitempty"`
	Users        []string `json:"-"`
}
