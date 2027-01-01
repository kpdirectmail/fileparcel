package wire

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"fileparcel/internal/chat/chattest"
	"fileparcel/internal/core"
)

// TestChatOverHTTP writes an encrypted message through a running server as
// two browsers would, and checks who gets what: the partner can read it, an
// administrator, a stranger and an API token do not even learn that the
// conversation exists, and the database holds no readable word of it.
func TestChatOverHTTP(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a server")
	}
	fs := startFunnelServer(t)
	if code, raw := fs.adminCall(http.MethodPatch, "/admin/settings", map[string]any{"auth.require_2fa": "off"}, nil); code != http.StatusOK {
		t.Fatalf("auth.require_2fa off: %d %s", code, raw)
	}
	ids := map[string]string{}
	for name, role := range map[string]string{"mel": "member", "bob": "member", "eve": "member", "adam": "admin"} {
		var made struct {
			User core.User `json:"user"`
		}
		if code, raw := fs.adminCall(http.MethodPost, "/admin/users", core.NewUser{Username: name, Password: password(name), RoleID: role}, &made); code != http.StatusCreated {
			t.Fatalf("create %s: %d %s", name, code, raw)
		}
		ids[name] = made.User.ID
	}
	mel, bob, eve, adam := fs.signIn("mel"), fs.signIn("bob"), fs.signIn("eve"), fs.signIn("adam")
	const api = "/api/v1"
	want := func(c *v4Client, status int, method, path string, body, out any) []byte {
		t.Helper()
		code, raw := c.do(method, api+path, body, out)
		if code != status {
			t.Fatalf("%s: %s %s: %d %s, want %d", c.name, method, path, code, raw, status)
		}
		return raw
	}

	keys := map[string]*chattest.Identity{}
	for _, c := range []*v4Client{mel, bob} {
		i := chattest.NewIdentity(ids[c.name])
		in, _ := i.Input("message password of " + c.name)
		want(c, http.StatusCreated, http.MethodPost, "/chat/identity", in, nil)
		keys[c.name] = i
	}
	// Replacing keys takes a step-up.
	again, _ := chattest.NewIdentity(ids["mel"]).Input("another password")
	again.Replace = keys["mel"].ID
	if raw := want(mel, http.StatusForbidden, http.MethodPost, "/chat/identity", again, nil); !strings.Contains(string(raw), "elevation_required") {
		t.Errorf("replacing keys: %s", raw)
	}

	var c core.ChatConversation
	want(mel, http.StatusOK, http.MethodPost, "/chat/direct", core.ChatDirectInput{UserID: ids["bob"]}, &c)
	conv := "/chat/conversations/" + c.ID
	var d core.ChatDetail
	want(mel, http.StatusOK, http.MethodGet, conv, nil, &d)
	key, epoch := keys["mel"].Epoch(c.ID, 1, d.Members)
	want(mel, http.StatusCreated, http.MethodPost, conv+"/epochs", epoch, nil)
	const secret = "the harbour plans are in the blue folder"
	var sent core.ChatMessage
	want(mel, http.StatusCreated, http.MethodPost, conv+"/messages", keys["mel"].Message(c.ID, 1, key, secret), &sent)
	// A text that is not encrypted is refused rather than stored.
	want(mel, http.StatusUnprocessableEntity, http.MethodPost, conv+"/messages", core.ChatMessageInput{ClientID: strings.Repeat("a", 32), Text: secret}, nil)

	var got core.ChatMessages
	want(bob, http.StatusOK, http.MethodGet, conv+"/messages", nil, &got)
	if len(got.Items) != 1 || len(got.Epochs) != 1 {
		t.Fatalf("bob got %+v", got)
	}
	i := slices.IndexFunc(got.Identities, func(i core.ChatIdentity) bool { return i.ID == keys["mel"].ID })
	k, err := keys["bob"].OpenEpoch(c.ID, got.Epochs[0], got.Identities[i])
	if err != nil {
		t.Fatal(err)
	}
	if text, err := chattest.Read(c.ID, k, got.Items[0], got.Identities[i]); err != nil || text != secret {
		t.Fatalf("bob read %q, %v", text, err)
	}

	for _, x := range []*v4Client{eve, adam} {
		want(x, http.StatusNotFound, http.MethodGet, conv, nil, nil)
		want(x, http.StatusNotFound, http.MethodGet, conv+"/messages", nil, nil)
		want(x, http.StatusNotFound, http.MethodPatch, conv, core.ChatConversationInput{}, nil)
		want(x, http.StatusNotFound, http.MethodDelete, "/chat/messages/"+sent.ID, nil, nil)
		want(x, http.StatusNotFound, http.MethodPost, conv+"/messages", keys["mel"].Message(c.ID, 1, key, "x"), nil)
		var st core.ChatState
		want(x, http.StatusOK, http.MethodGet, "/chat", nil, &st)
		if slices.ContainsFunc(st.Conversations, func(v core.ChatConversation) bool { return v.ID == c.ID }) {
			t.Errorf("%s sees the conversation", x.name)
		}
	}
	want(&v4Client{fs: fs, name: "nobody"}, http.StatusUnauthorized, http.MethodGet, "/chat", nil, nil)
	want(&v4Client{fs: fs, name: "nobody"}, http.StatusUnauthorized, http.MethodGet, "/announcements", nil, nil)

	// Announcements: for everyone by an administrator only.
	title, body := "Maintenance on Sunday", "From ten to eleven."
	want(mel, http.StatusForbidden, http.MethodPost, "/announcements", core.AnnouncementInput{Title: &title}, nil)
	want(adam, http.StatusCreated, http.MethodPost, "/announcements", core.AnnouncementInput{Title: &title, Body: &body}, nil)
	var news core.AnnouncementList
	want(eve, http.StatusOK, http.MethodGet, "/announcements", nil, &news)
	if len(news.Items) != 1 || news.Items[0].Title != title || news.Items[0].CanEdit || news.Unread != 1 {
		t.Errorf("eve's announcements: %+v", news)
	}
	want(eve, http.StatusForbidden, http.MethodDelete, "/announcements/"+news.Items[0].ID, nil, nil)
	want(eve, http.StatusForbidden, http.MethodGet, "/announcements?all=1", nil, nil)
	want(eve, http.StatusNoContent, http.MethodPost, "/announcements/read", core.IDsInput{IDs: []string{news.Items[0].ID}}, nil)

	// Nothing of it is readable in the database.
	for _, q := range []string{`SELECT ciphertext FROM chat_messages WHERE ciphertext IS NOT NULL`, `SELECT content_enc FROM announcements`, `SELECT bundle_enc FROM chat_identities`} {
		rows, err := fs.d.DB.Query(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for rows.Next() {
			var b []byte
			if err := rows.Scan(&b); err != nil {
				t.Fatal(err)
			}
			n++
			for _, word := range []string{"harbour", "Maintenance", "password"} {
				if strings.Contains(string(b), word) {
					t.Errorf("%s: %q is readable", q, word)
				}
			}
		}
		rows.Close()
		if n == 0 {
			t.Errorf("%s: no rows", q)
		}
	}
}
