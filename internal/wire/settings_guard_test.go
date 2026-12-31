package wire

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"fileparcel/internal/core"
	"fileparcel/internal/web"
)

// A listen address this computer does not have is only noticed at the next
// start, which then fails: with nobody at the machine the server is gone. It
// needs ?force=1, like the other settings that shut everybody out.
func TestBindAddressMustExist(t *testing.T) {
	g := newGuardEnv(t)
	h := web.NewRouter(g.d)
	for _, tc := range []struct {
		binds, query string
		status       int
	}{
		{`["203.0.113.7"]`, "", http.StatusConflict},
		{`["127.0.0.1","2001:db8::7"]`, "", http.StatusConflict},
		{`["203.0.113.7","203.0.113.7"]`, "", http.StatusUnprocessableEntity}, // the validation's own answer
		{`["127.0.0.1"]`, "", http.StatusOK},
		{`["0.0.0.0"]`, "", http.StatusOK},
		{`["::"]`, "", http.StatusOK},
		{`["203.0.113.7"]`, "?force=1", http.StatusOK}, // an interface that comes later
	} {
		before := strings.Join(g.d.Settings.Strings("server.bind"), " ")
		r := httptest.NewRequest(http.MethodPatch, "/api/v1/admin/settings"+tc.query, strings.NewReader(`{"server.bind":`+tc.binds+`}`))
		g.creds["olive"].apply(r)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var e struct {
			Error struct{ Code, Field, Message string } `json:"error"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &e)
		if rec.Code != tc.status || rec.Code != http.StatusOK && e.Error.Field != "server.bind" {
			t.Errorf("%s%s: %d %+v, want %d", tc.binds, tc.query, rec.Code, e.Error, tc.status)
		}
		if after := strings.Join(g.d.Settings.Strings("server.bind"), " "); tc.status != http.StatusOK && after != before {
			t.Errorf("%s: refused, but stored %s", tc.binds, after)
		}
	}
}

// The next start fails on a port that another program uses. The server's own
// ports are in use as well, by itself.
func TestPortMustBeFree(t *testing.T) {
	g := newGuardEnv(t)
	h := web.NewRouter(g.d)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	busy := ln.Addr().(*net.TCPAddr).Port
	patch := func(query, body string) (int, string) {
		r := httptest.NewRequest(http.MethodPatch, "/api/v1/admin/settings"+query, strings.NewReader(body))
		g.creds["olive"].apply(r)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var e struct {
			Error struct{ Field string } `json:"error"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &e)
		return rec.Code, e.Error.Field
	}
	for _, key := range []string{"server.https_port", "server.http_port"} {
		body := fmt.Sprintf(`{%q:%d}`, key, busy)
		if code, field := patch("", body); code != http.StatusConflict || field != key {
			t.Errorf("%s: %d %q, want 409", body, code, field)
		}
	}
	if code, _ := patch("", fmt.Sprintf(`{"server.bind":["127.0.0.2"],"server.http_port":%d}`, busy)); code == http.StatusConflict && runtime.GOOS == "linux" {
		t.Error("the port is free on the address that is set with it")
	}
	if code, _ := patch("", `{"server.bind":["::"],"server.http_port":0}`); code != http.StatusOK {
		t.Errorf("no HTTP port: %d", code)
	}
	if code, _ := patch("?force=1", fmt.Sprintf(`{"server.https_port":%d}`, busy)); code != http.StatusOK {
		t.Errorf("confirmed: %d", code)
	}
	// it is the port of this server from now on
	if code, _ := patch("", fmt.Sprintf(`{"server.https_port":%d}`, busy)); code != http.StatusOK {
		t.Errorf("its own port: %d", code)
	}
}

// Passphrase encryption without a passphrase makes every backup fail. The
// backup page refuses it; the settings, where the two are set one after the
// other, say so.
func TestBackupPassphraseMissingWarns(t *testing.T) {
	g := newGuardEnv(t)
	h := web.NewRouter(g.d)
	for _, tc := range []struct {
		body string
		warn bool
	}{
		{`{"backup.keep_last":5}`, false},
		{`{"backup.encryption":"passphrase"}`, true},
		{`{"backup.passphrase":"correct horse battery staple"}`, false},
		{`{"backup.encryption":"passphrase"}`, false},
		{`{"backup.passphrase":""}`, true},
		{`{"backup.encryption":"x25519"}`, false},
	} {
		r := httptest.NewRequest(http.MethodPatch, "/api/v1/admin/settings", strings.NewReader(tc.body))
		g.creds["olive"].apply(r)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var res core.SettingsResult
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		if rec.Code != http.StatusOK || (len(res.Warnings) == 1 && strings.Contains(res.Warnings[0], "every backup fails")) != tc.warn {
			t.Errorf("%s: %d %s, want a warning: %v", tc.body, rec.Code, rec.Body, tc.warn)
		}
	}
}
