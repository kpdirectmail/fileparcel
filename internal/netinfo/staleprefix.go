package netinfo

import (
	"net/netip"
	"slices"
	"strings"

	"fileparcel/internal/core"
)

// Old IPv6 prefixes in the allow list (DESIGN §10.3). The installer adds the
// global IPv6 prefix of the local network (DefaultAllowlist). Many internet
// providers assign another one from time to time: the old prefix may then
// belong to another customer, whom the allow list admits, while the devices
// here are refused over IPv6.

// ExposureStaleIPv6 is the ID of the finding.
const ExposureStaleIPv6 = "allow.stale_ipv6"

// globalV6 are the global unicast IPv6 addresses that are assigned (RFC
// 4291): the ones providers hand out. fc00::/7 (private) and 200::/7
// (Yggdrasil) lie outside.
var globalV6 = netip.MustParsePrefix("2000::/3")

// staleIPv6 reports the allowed global IPv6 networks that hold no address of
// this machine although it has global IPv6 addresses in others (nil: none).
// Without any, IPv6 may just be down and nothing is known about the prefix.
//
// Only entries that can come from an interface count: a /64, or the prefix
// length one of the current addresses has. A single address or a wider range
// was typed in by somebody. Nothing tells a /64 elsewhere that is allowed on
// purpose from an old one, so the hint leaves that decision to the reader.
func staleIPv6(m *matcher, ifaces []core.NetInterface) *core.Exposure {
	if m == nil || m.any {
		return nil // mode any does not use the allow list
	}
	var own []netip.Addr
	lengths := []int{64}
	global := false
	for _, ni := range ifaces {
		for _, a := range ni.Addrs {
			ip := a.Addr().Unmap().WithZone("")
			own = append(own, ip)
			if globalV6.Contains(ip) && offered(ni) {
				global = true
				lengths = append(lengths, a.Bits())
			}
		}
	}
	if !global {
		return nil
	}
	var stale []string
	for _, p := range m.allow {
		if !prefixContains(globalV6, p) || p.IsSingleIP() || !slices.Contains(lengths, p.Bits()) ||
			slices.ContainsFunc(own, p.Contains) || m.covers(p) == allowedNo {
			continue
		}
		stale = append(stale, p.String())
	}
	if len(stale) == 0 {
		return nil
	}
	// What the installer would allow today and the policy does not admit.
	var missing []string
	current, _ := DefaultAllowlist(ifaces, nil)
	for _, c := range current {
		p, err := netip.ParsePrefix(c)
		if err == nil && prefixContains(globalV6, p) && !p.IsSingleIP() && m.covers(p) == allowedNo {
			missing = append(missing, c)
		}
	}
	it, them := "an IPv6 network", "it"
	if len(stale) > 1 {
		it, them = "IPv6 networks", "them"
	}
	e := &core.Exposure{ID: ExposureStaleIPv6, Severity: "warn",
		Message: "The allow list admits " + strings.Join(stale, ", ") + ", " + it + " this machine has no address in. " +
			"If your internet provider has assigned another prefix since, strangers may use the old one now, and they can connect.",
		Hint: "Unless you allow " + them + " on purpose (a network elsewhere): fileparcel network allow remove " + strings.Join(stale, " ")}
	if len(missing) > 0 {
		e.Hint += " ; to admit the devices of the current network over IPv6: fileparcel network allow add " + strings.Join(missing, " ")
	}
	return e
}
