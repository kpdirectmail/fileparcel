// Package chattest is the browser's side of encrypted messages
// (web/static/js/chat/crypto.js) in Go, for tests. It is written from the
// description in docs/ENCRYPTION.md §12 with the standard library's HPKE, and
// shares no code with package chat, so that each checks the other.
package chattest

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"

	"fileparcel/internal/core"
	"fileparcel/internal/ids"
)

// Identity is a person's message keys with the private halves.
type Identity struct {
	core.ChatIdentity
	DHKey  *ecdh.PrivateKey
	SigKey *ecdsa.PrivateKey
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// Frame is every part after its length.
func Frame(parts ...any) []byte {
	var out []byte
	for _, p := range parts {
		var b []byte
		switch p := p.(type) {
		case string:
			b = []byte(p)
		case []byte:
			b = p
		case int64:
			b = []byte(strconv.FormatInt(p, 10))
		default:
			panic(fmt.Sprintf("cannot frame %T", p))
		}
		out = append(binary.BigEndian.AppendUint32(out, uint32(len(b))), b...)
	}
	return out
}

func sum(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

// NewIdentity makes message keys for the account userID.
func NewIdentity(userID string) *Identity {
	return FromKeys(userID, must(ecdh.P256().GenerateKey(rand.Reader)), must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)))
}

// FromKeys derives the identity of an account from its private keys.
func FromKeys(userID string, dh *ecdh.PrivateKey, sig *ecdsa.PrivateKey) *Identity {
	i := &Identity{DHKey: dh, SigKey: sig}
	i.UserID, i.DH, i.Sig = userID, dh.PublicKey().Bytes(), must(sig.PublicKey.ECDH()).Bytes()
	i.ID = "mky_" + ids.Encode32([16]byte(sum(Frame("fileparcel-chat-identity-v1", userID, i.DH, i.Sig))[:16]))
	return i
}

func gcm(key []byte) cipher.AEAD { return must(cipher.NewGCM(must(aes.NewCipher(key)))) }

func seal(key, plaintext, aad []byte) []byte {
	iv := random(12)
	return gcm(key).Seal(iv, iv, plaintext, aad)
}

func open(key, sealed, aad []byte) ([]byte, error) {
	if len(sealed) < 12 {
		return nil, errors.New("too short")
	}
	return gcm(key).Open(nil, sealed[:12], sealed[12:], aad)
}

// Secret is what opens the private keys: the key that wraps them and the
// proof for the server.
type Secret struct{ Wrap, Proof []byte }

func secret(master []byte) Secret {
	return Secret{must(hkdf.Key(sha256.New, master, nil, "fileparcel-chat-wrap-v1", 32)),
		must(hkdf.Key(sha256.New, master, nil, "fileparcel-chat-proof-v1", 32))}
}

// Password derives the secret of a message password.
func Password(password string, kdf *core.ChatKDF) Secret {
	return secret(must(pbkdf2.Key(sha256.New, password, kdf.Salt, kdf.Iterations, 32)))
}

// Recovery derives the secret of a recovery key (its 20 bytes).
func Recovery(key []byte) Secret { return secret(key) }

// Lock encrypts the private keys with s.
func (i *Identity) Lock(s Secret, kdf *core.ChatKDF) core.ChatLockInput {
	pt := must(json.Marshal(map[string][]byte{"dh": i.DHKey.Bytes(), "sig": must(i.SigKey.Bytes())}))
	return core.ChatLockInput{KDF: kdf, Proof: s.Proof, Wrapped: seal(s.Wrap, pt, Frame("fileparcel-chat-bundle-v1", i.ID))}
}

// Unlock opens the private keys of the identity pub.
func Unlock(pub core.ChatIdentity, s Secret, wrapped []byte) (*Identity, error) {
	pt, err := open(s.Wrap, wrapped, Frame("fileparcel-chat-bundle-v1", pub.ID))
	if err != nil {
		return nil, err
	}
	var k struct{ DH, Sig []byte }
	if err := json.Unmarshal(pt, &k); err != nil {
		return nil, err
	}
	dh, err := ecdh.P256().NewPrivateKey(k.DH)
	if err != nil {
		return nil, err
	}
	sig, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), k.Sig)
	if err != nil {
		return nil, err
	}
	i := FromKeys(pub.UserID, dh, sig)
	if i.ID != pub.ID {
		return nil, errors.New("other keys than announced")
	}
	return i, nil
}

// KDF is a cheap-as-allowed set of parameters with a fresh salt.
func KDF() *core.ChatKDF { return &core.ChatKDF{Salt: random(16), Iterations: 600_000} }

// Input is what the browser sends to store i, locked with password and the
// returned recovery key.
func (i *Identity) Input(password string) (in core.ChatIdentityInput, recovery []byte) {
	kdf := KDF()
	recovery = random(20)
	return core.ChatIdentityInput{ID: i.ID, DH: i.DH, Sig: i.Sig,
		Password: i.Lock(Password(password, kdf), kdf), Recovery: i.Lock(Recovery(recovery), nil)}, recovery
}

func (i *Identity) sign(payload []byte) []byte {
	r, s, err := ecdsa.Sign(rand.Reader, i.SigKey, sum(payload))
	if err != nil {
		panic(err)
	}
	return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
}

func verify(pub core.ChatIdentity, payload, sig []byte) bool {
	k, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pub.Sig)
	return err == nil && len(sig) == 64 && ecdsa.Verify(k, sum(payload), new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

func commitment(key []byte) []byte { return sum(Frame("fileparcel-chat-commitment-v1", key)) }

func keyInfo(conversation string, n int64, recipient string) []byte {
	return Frame("fileparcel-chat-key-v1", conversation, n, recipient)
}

func epochPayload(conversation string, n int64, creator string, commitment []byte, recipients []string) []byte {
	parts := []any{"fileparcel-chat-epoch-v1", conversation, n, creator, commitment}
	for _, r := range slices.Sorted(slices.Values(recipients)) {
		parts = append(parts, r)
	}
	return Frame(parts...)
}

// Epoch makes the key n of a conversation for the members who have message
// keys.
func (i *Identity) Epoch(conversation string, n int64, members []core.ChatMember) (key []byte, in core.ChatEpochInput) {
	key = random(32)
	in = core.ChatEpochInput{N: n, Commitment: commitment(key)}
	var to []string
	for _, m := range members {
		if m.Identity == nil {
			continue
		}
		pub := must(hpke.DHKEM(ecdh.P256()).NewPublicKey(m.Identity.DH))
		in.Keys = append(in.Keys, core.ChatSealedKey{Identity: m.Identity.ID,
			Sealed: must(hpke.Seal(pub, hpke.HKDFSHA256(), hpke.AES256GCM(), keyInfo(conversation, n, m.Identity.ID), key))})
		to = append(to, m.Identity.ID)
	}
	in.Signature = i.sign(epochPayload(conversation, n, i.ID, in.Commitment, to))
	return key, in
}

// OpenEpoch checks a key of a conversation and returns it.
func (i *Identity) OpenEpoch(conversation string, e core.ChatEpoch, creator core.ChatIdentity) ([]byte, error) {
	if creator.ID != e.Creator || !slices.Contains(e.Recipients, e.Creator) || !slices.Contains(e.Recipients, i.ID) {
		return nil, errors.New("not made by a member for this one")
	}
	if !verify(creator, epochPayload(conversation, e.N, e.Creator, e.Commitment, e.Recipients), e.Signature) {
		return nil, errors.New("wrong signature")
	}
	key, err := hpke.Open(must(hpke.NewDHKEMPrivateKey(i.DHKey)), hpke.HKDFSHA256(), hpke.AES256GCM(), keyInfo(conversation, e.N, i.ID), e.Key)
	if err != nil {
		return nil, err
	}
	if !slices.Equal(commitment(key), e.Commitment) {
		return nil, errors.New("not the key that was signed")
	}
	return key, nil
}

// pad puts the length in front and fills up to a power of two (≥ 128).
func pad(b []byte) []byte {
	n := 128
	for n < len(b)+4 {
		n *= 2
	}
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), append(b, make([]byte, n-len(b)-4)...)...)
}

// Message encrypts and signs a text.
func (i *Identity) Message(conversation string, n int64, key []byte, text string) core.ChatMessageInput {
	in := core.ChatMessageInput{ClientID: hex.EncodeToString(random(16)), Epoch: n}
	pt := must(json.Marshal(map[string]any{"v": 1, "text": text}))
	in.Ciphertext = seal(key, pad(pt), Frame("fileparcel-chat-message-v1", conversation, n, i.ID, in.ClientID))
	in.Signature = i.sign(Frame("fileparcel-chat-signature-v1", conversation, n, i.ID, in.ClientID, in.Ciphertext))
	return in
}

// Read checks the signature of a message and decrypts it.
func Read(conversation string, key []byte, m core.ChatMessage, sender core.ChatIdentity) (string, error) {
	if sender.ID != m.Identity || !verify(sender, Frame("fileparcel-chat-signature-v1", conversation, m.Epoch, sender.ID, m.ClientID, m.Ciphertext), m.Signature) {
		return "", errors.New("wrong signature")
	}
	pt, err := open(key, m.Ciphertext, Frame("fileparcel-chat-message-v1", conversation, m.Epoch, sender.ID, m.ClientID))
	if err != nil {
		return "", err
	}
	n := binary.BigEndian.Uint32(pt)
	if int(n) > len(pt)-4 {
		return "", errors.New("wrong length")
	}
	var v struct {
		V    int
		Text string
	}
	if err := json.Unmarshal(pt[4:4+n], &v); err != nil || v.V != 1 {
		return "", fmt.Errorf("not a message: %v", err)
	}
	return v.Text, nil
}
