package server

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fileparcel/internal/web/mw"
)

// TestEventStreamsAreFlushed: over the Tailscale listeners live events stayed
// in the buffer: the rolling write deadline hid that the connection can flush.
func TestEventStreamsAreFlushed(t *testing.T) {
	sse := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		rc := http.NewResponseController(w)
		w.WriteHeader(200)
		fmt.Fprint(w, "retry: 5000\n: connected\n\n")
		if err := rc.Flush(); err != nil {
			t.Errorf("flush: %v", err)
		}
		tk := time.NewTicker(200 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-tk.C:
				io.WriteString(w, ": ping\n\n")
				rc.Flush()
			}
		}
	})
	chain := mw.Recover(mw.AccessLog(sse)) // the wrappers of the router
	for name, h := range map[string]http.Handler{
		"main listener":    (&streams{}).wrap(chain),
		"ingress listener": (&streams{}).wrap(paced(writeIdleTimeout)(chain)),
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(h)
			defer srv.Close()
			defer srv.CloseClientConnections()
			got := make(chan string, 1)
			go func() {
				resp, err := http.Get(srv.URL)
				if err != nil {
					got <- "error " + err.Error()
					return
				}
				defer resp.Body.Close()
				l, _ := bufio.NewReader(resp.Body).ReadString('\n')
				got <- l
			}()
			select {
			case l := <-got:
				if !strings.HasPrefix(l, "retry:") {
					t.Errorf("first line %q", l)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("nothing arrived within 3 s although the handler flushed 15 times")
			}
		})
	}
}
