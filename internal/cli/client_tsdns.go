package cli

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"fileparcel/internal/tslocal"
)

// lookupHost resolves a name with this computer's DNS (a variable for tests).
var lookupHost = func(ctx context.Context, name string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", name)
}

// dialError explains a failed connection to a *.ts.net server from a computer
// that does not use Tailscale's DNS: the name is then unknown, or leads to
// Tailscale's public Funnel servers, which end the connection with a bare
// "EOF" on every port that Funnel does not publish. Other errors stay as
// they are.
func (c *Client) dialError(ctx context.Context, err error) error {
	if c.mode != ModeRemote || c.base == nil || ctx.Err() != nil {
		return err
	}
	name := strings.TrimSuffix(strings.ToLower(c.base.Hostname()), ".")
	if !strings.HasSuffix(name, ".ts.net") {
		return err
	}
	lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addrs, lerr := lookupHost(lctx, name)
	var de *net.DNSError
	what := name + " leads to Tailscale's public servers from this computer, not to your server"
	switch {
	case lerr != nil && errors.As(lerr, &de) && de.IsNotFound:
		what = "this computer does not find " + name
	case lerr != nil || len(addrs) == 0:
		return err
	}
	for _, a := range addrs {
		if tslocal.IsTailnetAddr(a) {
			return err // the right address: another problem
		}
	}
	return &hintError{err, what + ": connect Tailscale here and let it answer names " +
		"(sudo tailscale set --accept-dns=true ; on Linux also: sudo systemctl restart tailscaled)"}
}
