package server

import (
	"bufio"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A client that stops reading a response over an ingress listener is cut
// off; one that reads slowly gets everything, and a kept-alive connection is
// usable after a pause longer than the deadline.
func TestPacedResponses(t *testing.T) {
	const d = 300 * time.Millisecond
	const size = 24 << 20
	ended := make(chan error, 1)
	srv := httptest.NewServer(paced(d)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/small" {
			_, _ = io.WriteString(w, "ok")
			return
		}
		_, err := io.Copy(w, io.LimitReader(strings.NewReader(strings.Repeat("x", size)), size))
		ended <- err
	})))
	t.Cleanup(srv.Close)

	stalled, _ := dialRaw(t, srv)
	writeHead(t, stalled, "GET", "/big", -1)
	select {
	case err := <-ended:
		if err == nil {
			t.Fatal("the whole response was written to a client that reads nothing")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a client that reads nothing still holds the request")
	}

	c, br := dialRaw(t, srv)
	for range 2 {
		writeHead(t, c, "GET", "/small", -1)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("kept-alive connection: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		time.Sleep(2 * d)
	}
	writeHead(t, c, "GET", "/big", -1)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	slow := bufio.NewReaderSize(resp.Body, 1<<20)
	var got int64
	for {
		n, err := io.CopyN(io.Discard, slow, 1<<20)
		got += n
		if err != nil {
			break
		}
		time.Sleep(d / 10) // slower than the server, far faster than the limit
	}
	if got != size {
		t.Fatalf("a slow reader got %d of %d bytes", got, size)
	}
}

// A sender that trickles a body is cut off although it never pauses for as
// long as the rolling deadline.
func TestBodyTimeoutTrickle(t *testing.T) {
	const grace = 600 * time.Millisecond
	ended := make(chan time.Duration, 1)
	srv := httptest.NewServer(bodyTimeout(time.Minute, grace)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			ended <- time.Since(start)
			return
		}
		ended <- 0
	})))
	t.Cleanup(srv.Close)
	c, _ := dialRaw(t, srv)
	writeHead(t, c, "POST", "/", 1000)
	stop := time.After(10 * time.Second)
	for {
		select {
		case took := <-ended:
			if took == 0 || took < grace-50*time.Millisecond || took > 10*grace {
				t.Fatalf("ended after %v, want about %v", took, grace)
			}
		case <-stop:
			t.Fatal("a trickling sender still holds the request")
		case <-time.After(100 * time.Millisecond):
			_, _ = c.Write([]byte("a"))
			continue
		}
		break
	}
	// The same body in time.
	c, _ = dialRaw(t, srv)
	writeHead(t, c, "POST", "/", 1000)
	_, _ = c.Write(make([]byte, 1000))
	if took := <-ended; took != 0 {
		t.Fatalf("a normal body was cut off after %v", took)
	}
}
