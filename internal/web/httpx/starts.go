package httpx

import (
	"net/http"
	"strings"
	"sync"
	"time"
)

// DeliversStart reports whether a content response with status code and
// headers h sends the file from its first byte: a 200 (the whole file, also
// when a Range was ignored or an If-Range did not match), a 206 whose range
// starts at byte 0, or a multipart/byteranges 206 (browsers and players never
// ask for several ranges, so every one counts). 304, 412 and 416 send nothing.
func DeliversStart(code int, h http.Header) bool {
	switch code {
	case http.StatusOK:
		return true
	case http.StatusPartialContent:
		if strings.HasPrefix(h.Get("Content-Range"), "bytes 0-") {
			return true
		}
		mt, _, _ := strings.Cut(h.Get("Content-Type"), ";")
		return strings.EqualFold(strings.TrimSpace(mt), "multipart/byteranges")
	}
	return false
}

// Starts remembers who was logged as downloading which file, so that the
// later ranges of the same download (a media player seeking, a resumed
// transfer) are not logged again, while a transfer that merely skips the
// first bytes ("Range: bytes=1-") is. The zero value is ready to use.
type Starts struct {
	mu sync.Mutex
	at map[string]time.Time
}

const (
	startsFor = 6 * time.Hour // how long later ranges belong to a logged download
	startsMax = 4096          // when full, everything is forgotten: more is logged, never less
)

// Log reports whether a response with status code and headers h has to be
// logged as a download; key names the reader and the version of the file.
func (s *Starts) Log(key string, code int, h http.Header, now time.Time) bool {
	first := DeliversStart(code, h)
	if !first && code != http.StatusPartialContent {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.at[key]; ok && !first && now.Sub(t) < startsFor {
		return false
	}
	if s.at == nil || len(s.at) >= startsMax {
		s.at = map[string]time.Time{}
	}
	s.at[key] = now
	return true
}

// Forget takes back what Log noted for key, after the answer was refused and
// nothing was logged: a later range of the file has to be then.
func (s *Starts) Forget(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.at, key)
}
