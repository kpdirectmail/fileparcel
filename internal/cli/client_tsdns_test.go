package cli

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

// A *.ts.net server that this computer's DNS sends to Tailscale's public
// servers, or does not know, is explained; other failures stay as they are.
func TestTailscaleNameHint(t *testing.T) {
	old := lookupHost
	defer func() { lookupHost = old }()
	addr := func(s ...string) func(context.Context, string) ([]netip.Addr, error) {
		return func(context.Context, string) ([]netip.Addr, error) {
			var out []netip.Addr
			for _, a := range s {
				out = append(out, netip.MustParseAddr(a))
			}
			return out, nil
		}
	}
	fails := func(notFound bool) func(context.Context, string) ([]netip.Addr, error) {
		return func(context.Context, string) ([]netip.Addr, error) {
			return nil, &net.DNSError{Err: "x", IsNotFound: notFound}
		}
	}
	for _, c := range []struct {
		name, server string
		lookup       func(context.Context, string) ([]netip.Addr, error)
		want         string
	}{
		{"public servers", "https://box.tail1234.ts.net:8443", addr("2001:db8::47e"), "leads to Tailscale's public servers"},
		{"not found", "https://box.tail1234.ts.net:8443", fails(true), "does not find box.tail1234.ts.net"},
		{"right address", "https://box.tail1234.ts.net:8443", addr("100.101.102.103"), ""},
		{"right IPv6 address", "https://box.tail1234.ts.net:8443", addr("fd7a:115c:a1e0::1"), ""},
		{"DNS down", "https://box.tail1234.ts.net:8443", fails(false), ""},
		{"other name", "https://files.example.lan:8443", addr("2001:db8::47e"), ""},
	} {
		lookupHost = c.lookup
		base, err := url.Parse(c.server)
		if err != nil {
			t.Fatal(err)
		}
		err = (&Client{mode: ModeRemote, base: base}).dialError(context.Background(), io.EOF)
		var he *hintError
		if !errors.Is(err, io.EOF) || errors.As(err, &he) != (c.want != "") || c.want != "" && !strings.Contains(he.hint, c.want) {
			t.Errorf("%s: %v, want a hint with %q", c.name, err, c.want)
		}
	}
	// Never for the admin socket, and not after Ctrl-C.
	lookupHost = addr("2001:db8::47e")
	base, _ := url.Parse("https://box.tail1234.ts.net:8443")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := (&Client{mode: ModeRemote, base: base}).dialError(ctx, io.EOF); err != io.EOF {
		t.Errorf("cancelled: %v", err)
	}
	if err := (&Client{mode: ModeSocket, base: base}).dialError(context.Background(), io.EOF); err != io.EOF {
		t.Errorf("socket: %v", err)
	}
}
