package httpx

import (
	"fmt"
	"net/http"
	"testing"
	"time"
)

func TestStarts(t *testing.T) {
	var s Starts
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	rng := func(v string) http.Header { return http.Header{"Content-Range": {v}} }
	for i, c := range []struct {
		key  string
		code int
		h    http.Header
		at   time.Duration
		want bool
	}{
		{"a", 206, rng("bytes 1-9/10"), 0, true}, // all but the first byte, no start before
		{"a", 206, rng("bytes 5-9/10"), 0, false},
		{"a", 206, rng("bytes 0-9/10"), 0, true}, // every start counts
		{"a", 200, http.Header{}, 0, true},
		{"b", 206, rng("bytes 5-9/10"), 0, true}, // somebody else, or another version
		{"c", 304, http.Header{}, 0, false},
		{"c", 416, rng("bytes */10"), 0, false},
		{"c", 206, http.Header{"Content-Type": {"multipart/byteranges; boundary=x"}}, 0, true},
		{"a", 206, rng("bytes 5-9/10"), startsFor - time.Second, false},
		{"a", 206, rng("bytes 5-9/10"), startsFor, true},
	} {
		if got := s.Log(c.key, c.code, c.h, now.Add(c.at)); got != c.want {
			t.Errorf("%d: %s %d %v: %v", i, c.key, c.code, c.h, got)
		}
	}
	for i := range 3 * startsMax {
		s.Log(fmt.Sprint("k", i), 200, http.Header{}, now)
	}
	if len(s.at) > startsMax {
		t.Errorf("%d entries kept", len(s.at))
	}
}
