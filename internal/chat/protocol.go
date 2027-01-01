package chat

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"slices"
	"strconv"

	"fileparcel/internal/ids"
)

// The protocol of encrypted conversations (docs/ENCRYPTION.md §12). Browsers
// do the encryption (web/static/js/chat/crypto.js); the server computes the
// same identifiers and checks the signatures, so that a broken or dishonest
// client cannot store what the others could not use.
//
//	frame(a, b, …)  = every part after its length (4 bytes, big endian)
//	identity id     = "mky_" + base32(SHA-256(frame(ctxIdentity, user, dh, sig))[:16])
//	sealed key      = HPKE base mode, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256,
//	                  AES-256-GCM, info = frame(ctxKey, conversation, n, recipient id)
//	commitment      = SHA-256(frame(ctxCommit, key))
//	epoch signature = ECDSA P-256/SHA-256 over frame(ctxEpoch, conversation, n,
//	                  creator id, commitment, recipient ids in ascending order …)
//	ciphertext      = nonce (12) || AES-256-GCM(key, padded text,
//	                  aad = frame(ctxMessage, conversation, n, sender id, client id))
//	signature       = the same over frame(ctxSignature, conversation, n,
//	                  sender id, client id, ciphertext)
//
// Signatures are r || s (64 bytes), as WebCrypto makes them.
const (
	ctxIdentity  = "fileparcel-chat-identity-v1"
	ctxKey       = "fileparcel-chat-key-v1"
	ctxCommit    = "fileparcel-chat-commitment-v1"
	ctxEpoch     = "fileparcel-chat-epoch-v1"
	ctxMessage   = "fileparcel-chat-message-v1"
	ctxSignature = "fileparcel-chat-signature-v1"
)

// Sizes of the protocol.
const (
	pointLen      = 65      // an uncompressed P-256 point
	signatureLen  = 64      // r || s
	commitmentLen = 32      // SHA-256
	sealedKeyLen  = 65 + 48 // encapsulated key + 32-byte key + tag
	gcmOverhead   = 12 + 16 // nonce + tag
	minPadded     = 128     // the shortest padded text
	maxPadded     = 32 << 10
)

func frame(parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += 4 + len(p)
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = binary.BigEndian.AppendUint32(out, uint32(len(p)))
		out = append(out, p...)
	}
	return out
}

// identityID derives the id of a pair of public keys of an account.
func identityID(userID string, dh, sig []byte) string {
	sum := sha256.Sum256(frame([]byte(ctxIdentity), []byte(userID), dh, sig))
	return ids.PrefixMessageKeys + "_" + ids.Encode32([16]byte(sum[:16]))
}

// validPublicKeys reports whether both keys are points of the curve, and not
// the same one (a key for signing must not open anything).
func validPublicKeys(dh, sig []byte) bool {
	if len(dh) != pointLen || len(sig) != pointLen || bytes.Equal(dh, sig) {
		return false
	}
	if _, err := ecdh.P256().NewPublicKey(dh); err != nil {
		return false
	}
	_, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), sig)
	return err == nil
}

func num(n int64) []byte { return strconv.AppendInt(nil, n, 10) }

// epochPayload is what the creator of an epoch signs; recipients in any order.
func epochPayload(conversation string, n int64, creator string, commitment []byte, recipients []string) []byte {
	parts := [][]byte{[]byte(ctxEpoch), []byte(conversation), num(n), []byte(creator), commitment}
	for _, r := range slices.Sorted(slices.Values(recipients)) {
		parts = append(parts, []byte(r))
	}
	return frame(parts...)
}

// messagePayload is what the sender of a message signs.
func messagePayload(conversation string, n int64, sender, clientID string, ciphertext []byte) []byte {
	return frame([]byte(ctxSignature), []byte(conversation), num(n), []byte(sender), []byte(clientID), ciphertext)
}

// verify checks a signature (r || s) of the signing key sigPub over payload.
func verify(sigPub, payload, signature []byte) bool {
	if len(signature) != signatureLen {
		return false
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), sigPub)
	if err != nil {
		return false
	}
	sum := sha256.Sum256(payload)
	r, s := new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])
	return ecdsa.Verify(pub, sum[:], r, s)
}

// paddedLen reports whether a ciphertext of n bytes holds a text padded to
// one of the fixed sizes (128 bytes, 256, … 32 KiB), which hide its length.
func paddedLen(n int) bool {
	n -= gcmOverhead
	return n >= minPadded && n <= maxPadded && n&(n-1) == 0
}

// validClientID accepts the 32 lowercase hex characters a client draws for
// every message.
func validClientID(s string) bool { return ids.ValidBlobID(s) }
