package mdns

import (
	"net"
	"net/netip"
	"runtime"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// The builtin responder answered unicast queries from anywhere, one packet
// per question. Its sockets now take unicast packets only from the subnets of
// the published interfaces (RFC 6762 §11); multicast ones always arrive.
func TestOnLinkFilter(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("socket filters are Linux-only")
	}
	prefixes := func(l ...string) (out []netip.Prefix) {
		for _, s := range l {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}
	// arrives sends one packet from src to a filtered socket on addr.
	arrives := func(t *testing.T, src, addr string, on []netip.Prefix) bool {
		t.Helper()
		v6 := netip.MustParseAddr(addr).Is6()
		c, err := net.ListenPacket("udp", net.JoinHostPort(addr, "0"))
		if err != nil {
			t.Skipf("no %s here: %v", addr, err)
		}
		defer c.Close()
		f, err := onLinkFilter(v6, on)
		if err != nil {
			t.Fatal(err)
		}
		if v6 {
			err = ipv6.NewPacketConn(c).SetBPF(f)
		} else {
			err = ipv4.NewPacketConn(c).SetBPF(f)
		}
		if err != nil {
			t.Fatal(err)
		}
		s, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(src)}, c.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if _, err := s.Write([]byte("query")); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		b := make([]byte, 16)
		n, _, err := c.ReadFrom(b)
		if err == nil && string(b[:n]) != "query" {
			t.Fatalf("the packet was cut: %q", b[:n])
		}
		return err == nil
	}
	for _, tc := range []struct {
		src, addr string
		on        []netip.Prefix
		want      bool
	}{
		{"127.0.0.1", "127.0.0.1", nil, false},
		{"127.0.0.1", "127.0.0.1", prefixes("192.168.1.0/24", "127.0.0.2/32", "::1/128"), false},
		{"127.0.0.2", "127.0.0.1", prefixes("192.168.1.0/24", "127.0.0.2/32"), true},
		{"127.0.0.1", "127.0.0.1", prefixes("127.0.0.0/8"), true},
		{"::1", "::1", nil, false},
		{"::1", "::1", prefixes("2001:db8::/64", "::2/128", "::100:0:0:0/72", "127.0.0.0/8"), false},
		{"::1", "::1", prefixes("2001:db8::/64", "::/72"), true},
		{"::1", "::1", prefixes("::1/128"), true},
	} {
		if got := arrives(t, tc.src, tc.addr, tc.on); got != tc.want {
			t.Errorf("from %s to %s with %v: arrives %v, want %v", tc.src, tc.addr, tc.on, got, tc.want)
		}
	}

	// The subnets come from the interfaces themselves.
	lo := loopbackIface(t)
	if on := linkPrefixes([]net.Interface{lo}); !slices.Contains(on, netip.MustParsePrefix("127.0.0.0/8")) {
		t.Fatalf("subnets of the loopback interface: %v", on)
	}
}
