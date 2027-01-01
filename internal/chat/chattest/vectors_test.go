package chattest

import (
	"encoding/base32"
	"encoding/json"
	"flag"
	"os"
	"strings"
	"testing"

	"fileparcel/internal/core"
)

var update = flag.Bool("update", false, "write new vectors for the browsers")

// vectorsFile holds what each side encrypted: "go" is opened by the browsers
// (tests/ui/test_messages.py), "js" by TestVectors.
const vectorsFile = "../../../tests/ui/testdata/chat_vectors.json"

type vector struct {
	Password     string             `json:"password"`
	Recovery     string             `json:"recovery"`
	Identity     core.ChatIdentity  `json:"identity"`
	PasswordLock core.ChatLockInput `json:"password_lock"`
	RecoveryLock core.ChatLockInput `json:"recovery_lock"`
	Conversation string             `json:"conversation"`
	Epoch        core.ChatEpoch     `json:"epoch"`
	Message      core.ChatMessage   `json:"message"`
	Text         string             `json:"text"`
}

var recoveryDigits = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

func recoveryText(key []byte) string {
	s := recoveryDigits.EncodeToString(key)
	out := "FPMK"
	for ; s != ""; s = s[4:] {
		out += "-" + s[:4]
	}
	return out
}

func makeVector() vector {
	const conv = "cnv_0000000000000000000000vect"
	v := vector{Password: "correct horse é battery", Conversation: conv, Text: "Grüße, 世界 👋\nsecond line"}
	i := NewIdentity("usr_0000000000000000000000vect")
	in, recovery := i.Input(v.Password)
	v.Identity, v.Recovery, v.PasswordLock, v.RecoveryLock = i.ChatIdentity, recoveryText(recovery), in.Password, in.Recovery
	key, e := i.Epoch(conv, 7, []core.ChatMember{{Identity: &i.ChatIdentity}})
	v.Epoch = core.ChatEpoch{N: 7, Creator: i.ID, Recipients: []string{i.ID}, Commitment: e.Commitment, Signature: e.Signature, Key: e.Keys[0].Sealed}
	m := i.Message(conv, 7, key, v.Text)
	v.Message = core.ChatMessage{ClientID: m.ClientID, Epoch: 7, Identity: i.ID, Ciphertext: m.Ciphertext, Signature: m.Signature}
	return v
}

func checkVector(t *testing.T, v vector) {
	t.Helper()
	recovery, err := recoveryDigits.DecodeString(strings.ReplaceAll(strings.TrimPrefix(v.Recovery, "FPMK-"), "-", ""))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		s    Secret
		lock core.ChatLockInput
	}{
		"password": {Password(v.Password, v.PasswordLock.KDF), v.PasswordLock},
		"recovery": {Recovery(recovery), v.RecoveryLock},
	} {
		if string(c.s.Proof) != string(c.lock.Proof) {
			t.Errorf("%s: another proof", name)
		}
		i, err := Unlock(v.Identity, c.s, c.lock.Wrapped)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		key, err := i.OpenEpoch(v.Conversation, v.Epoch, v.Identity)
		if err != nil {
			t.Fatalf("%s: the key of the conversation: %v", name, err)
		}
		got, err := Read(v.Conversation, key, v.Message, v.Identity)
		if err != nil || got != v.Text {
			t.Fatalf("%s: read %q, %v; want %q", name, got, err, v.Text)
		}
	}
}

func TestVectors(t *testing.T) {
	all := map[string]vector{}
	data, err := os.ReadFile(vectorsFile)
	if err == nil {
		err = json.Unmarshal(data, &all)
	}
	if *update {
		all["go"] = makeVector()
		if data, err = json.MarshalIndent(all, "", " "); err == nil {
			err = os.WriteFile(vectorsFile, append(data, '\n'), 0o644)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, side := range []string{"go", "js"} {
		v, ok := all[side]
		if !ok {
			t.Errorf("no vectors from %s", side)
			continue
		}
		checkVector(t, v)
	}
}
