package tslocal

import "net/netip"

// The address ranges Tailscale gives to devices.
var (
	tailnetV4 = netip.MustParsePrefix("100.64.0.0/10")
	tailnetV6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// IsTailnetAddr reports whether a is in Tailscale's own address ranges.
func IsTailnetAddr(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	return tailnetV4.Contains(a) || tailnetV6.Contains(a)
}
