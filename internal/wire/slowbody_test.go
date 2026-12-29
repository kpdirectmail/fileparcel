package wire

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"filippo.io/age"

	"fileparcel/internal/core"
	"fileparcel/internal/web"
)

// endReader runs meanwhile when the reader before it is used up.
type endReader struct{ meanwhile func() }

func (r *endReader) Read([]byte) (int, error) {
	if f := r.meanwhile; f != nil {
		r.meanwhile = nil
		f()
	}
	return 0, io.EOF
}

// A client sends the body of a request at its own pace (server.bodyTimeout
// allows minutes). What the caller may do is decided when all of it is there,
// not when it began: an administrator who was disabled, demoted or signed out
// meanwhile must not finish a change they had begun before.
func TestRightsAtTheEndOfASlowRequest(t *testing.T) {
	ctx := context.Background()
	sys := core.SystemPrincipal(core.ViaOffline)
	member := core.RoleMember
	for _, tc := range []struct {
		name string
		who  string
		do   func(g *guardEnv, id string) error
		want int
	}{
		{"unchanged", "adam", func(*guardEnv, string) error { return nil }, http.StatusCreated},
		{"unchanged token", "adam admin token", func(*guardEnv, string) error { return nil }, http.StatusCreated},
		{"stepped up in another tab", "adam", func(g *guardEnv, _ string) error {
			_, err := g.d.Auth.RotateSession(ctx, g.principal(g.creds["adam"])) // the cookie has a new value now
			return err
		}, http.StatusCreated},
		{"disabled", "adam", func(g *guardEnv, id string) error { return g.d.Users.SetStatus(ctx, sys, id, core.UserDisabled) }, http.StatusUnauthorized},
		{"disabled token", "adam admin token", func(g *guardEnv, id string) error { return g.d.Users.SetStatus(ctx, sys, id, core.UserDisabled) }, http.StatusUnauthorized},
		{"signed out", "adam", func(g *guardEnv, id string) error { return g.d.Auth.RevokeAllSessions(ctx, sys, id, "") }, http.StatusUnauthorized},
		{"demoted", "adam", func(g *guardEnv, id string) error {
			_, err := g.d.Users.Update(ctx, sys, id, core.UserUpdate{Role: &member})
			return err
		}, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newGuardEnv(t)
			adam, err := g.d.Users.GetByUsername(ctx, "adam")
			if err != nil {
				t.Fatal(err)
			}
			body, _ := json.Marshal(core.NewUser{Username: "backdoor", Role: core.RoleAdmin, Password: "Correct-horse-battery-1x"})
			r := httptest.NewRequest(http.MethodPost, "/api/v1/admin/users", io.MultiReader(bytes.NewReader(body), &endReader{func() {
				if err := tc.do(g, adam.ID); err != nil {
					t.Error(err)
				}
			}}))
			r.Header.Set("Content-Type", "application/json")
			g.creds[tc.who].apply(r)
			rec := httptest.NewRecorder()
			web.NewRouter(g.d).ServeHTTP(rec, r)
			if rec.Code != tc.want {
				t.Errorf("status %d %s, want %d", rec.Code, rec.Body, tc.want)
			}
			if u, err := g.d.Users.GetByUsername(ctx, "backdoor"); (err == nil) != (tc.want == http.StatusCreated) {
				t.Errorf("the new account: %+v %v", u, err)
			}
		})
	}
}

// The same for the bodies that are not JSON and take effect with their end: a
// small file, which is stored at once, and an imported backup.
func TestRightsAtTheEndOfASlowUpload(t *testing.T) {
	ctx := context.Background()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	var sealed, form bytes.Buffer
	w, err := age.Encrypt(&sealed, id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("hello"))
	_ = w.Close()
	data := sealed.Bytes()
	mw := multipart.NewWriter(&form)
	fw, _ := mw.CreateFormFile("file", "x.fpbak")
	_, _ = fw.Write(data)
	_ = mw.Close()
	for _, tc := range []struct {
		name, ctype string
		body        []byte
		chunked     bool // the length is not announced
	}{
		{name: "small file", body: data},
		{name: "small file, chunked", body: data, chunked: true},
		{name: "backup", body: data},
		{name: "backup, multipart", body: form.Bytes(), ctype: mw.FormDataContentType()},
	} {
		for _, disabled := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{false: "", true: ", disabled"}[disabled], func(t *testing.T) {
				g := newGuardEnv(t)
				adam, err := g.d.Users.GetByUsername(ctx, "adam")
				if err != nil {
					t.Fatal(err)
				}
				method, path := http.MethodPost, "/api/v1/admin/backups/import"
				if strings.HasPrefix(tc.name, "small") {
					p := g.principal(g.creds["adam"])
					spaces, err := g.d.Files.Spaces(ctx, p)
					if err != nil {
						t.Fatal(err)
					}
					b, err := g.d.Uploads.CreateBatch(ctx, core.UploadActor{P: p}, core.BatchInput{FolderID: spaces[0].RootID,
						Files: []core.UploadFileInput{{ClientRef: "1", RelPath: "late.txt", Size: int64(len(data))}}})
					if err != nil {
						t.Fatal(err)
					}
					method, path = http.MethodPut, "/api/v1/upload-batches/"+b.ID+"/small?ref=1"
				}
				most := bytes.Index(tc.body, data) + len(data) - 1
				r := httptest.NewRequest(method, path, io.MultiReader(bytes.NewReader(tc.body[:most]), &endReader{func() {
					if !disabled {
						return
					}
					if err := g.d.Users.SetStatus(ctx, core.SystemPrincipal(core.ViaOffline), adam.ID, core.UserDisabled); err != nil {
						t.Error(err)
					}
				}}, bytes.NewReader(tc.body[most:])))
				if !tc.chunked {
					r.ContentLength = int64(len(tc.body))
				}
				if tc.ctype != "" {
					r.Header.Set("Content-Type", tc.ctype)
				}
				sum := sha256.Sum256(data)
				r.Header.Set("X-FP-SHA256", hex.EncodeToString(sum[:]))
				g.creds["adam"].apply(r)
				rec := httptest.NewRecorder()
				web.NewRouter(g.d).ServeHTTP(rec, r)
				var stored int
				if err := g.d.DB.QueryRow(ctx, `SELECT (SELECT COUNT(*) FROM nodes WHERE name = 'late.txt') +
					(SELECT COUNT(*) FROM backups)`).Scan(&stored); err != nil {
					t.Fatal(err)
				}
				if ok := rec.Code/100 == 2; ok == disabled || (stored == 1) == disabled || disabled && rec.Code != http.StatusUnauthorized {
					t.Errorf("status %d %s, %d stored", rec.Code, rec.Body, stored)
				}
			})
		}
	}
}
