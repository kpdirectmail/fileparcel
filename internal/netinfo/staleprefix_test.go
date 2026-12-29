package netinfo

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"fileparcel/internal/core"
)

func TestStaleIPv6(t *testing.T) {
	iface := func(name, kind, role string, addrs ...string) core.NetInterface {
		return core.NetInterface{Name: name, Kind: kind, Role: role, Up: true, Addrs: pfx(addrs...)}
	}
	lan := func(addrs ...string) []core.NetInterface {
		return []core.NetInterface{iface("eth0", core.IfLAN, core.VPNRoleLocal, append(addrs, "192.168.1.10/24", "fe80::1/64")...)}
	}
	down := iface("wg0", core.IfWireGuard, core.VPNRoleUnknown, "2001:db8:1:1::9/64")
	down.Up = false
	const old, now = "2001:db8:1:1::/64", "2001:db8:2:1::/64"
	for _, c := range []struct {
		name        string
		mode        string // "" = allowlist
		allow, deny []string
		ifaces      []core.NetInterface
		remove, add string // what the hint names; remove "" = no finding
	}{
		{name: "another prefix now", allow: []string{"192.168.1.0/24", old}, ifaces: lan("2001:db8:2:1::6/64"), remove: old, add: now},
		{name: "private mode uses the list too", mode: core.AccessPrivate, allow: []string{old}, ifaces: lan("2001:db8:2:1::6/64"), remove: old, add: now},
		{name: "the current one is allowed as well", allow: []string{old, now}, ifaces: lan("2001:db8:2:1::6/64"), remove: old},
		{name: "two old ones", allow: []string{old, "2001:db8:3:1::/64", now}, ifaces: lan("2001:db8:2:1::6/64"), remove: old + " 2001:db8:3:1::/64"},
		{name: "a prefix length of an interface", allow: []string{"2001:db8:1:100::/56"}, ifaces: lan("2001:db8:2:100::6/56"),
			remove: "2001:db8:1:100::/56", add: "2001:db8:2:100::/56"},
		{name: "a single current address is not a network to add", allow: []string{old}, ifaces: lan("2001:db8:2:1::6/128"), remove: old},
		{name: "a network of the provider is not to be added", allow: []string{old},
			ifaces: []core.NetInterface{iface("eth0", core.IfLAN, core.VPNRoleLocal, "203.0.113.5/24", "2001:db8:2:1::6/64")}, remove: old},

		{name: "still in it", allow: []string{old}, ifaces: lan("2001:db8:1:1::6/64", "2001:db8:2:1::6/64")},
		{name: "still in it on an interface that is down", allow: []string{old}, ifaces: append(lan("2001:db8:2:1::6/64"), down)},
		{name: "no global IPv6 at the moment", allow: []string{old}, ifaces: lan("fd00:1::5/64")},
		{name: "global IPv6 only through an exit VPN", allow: []string{old},
			ifaces: append(lan(), iface("wg0-mullvad", core.IfExitVPN, core.VPNRoleEgress, "2001:db8:2:1::6/128"))},
		{name: "a single device", allow: []string{"2001:db8:1:1::5", "2001:db8:1:1::6/128"}, ifaces: lan("2001:db8:2:1::6/64")},
		{name: "a wider range typed in by hand", allow: []string{"2001:db8:1::/48", "2000::/3", "::/0"}, ifaces: lan("2001:db8:2:1::6/64")},
		{name: "private and overlay networks", allow: []string{"fd00:9::/64", "300:1:2:3::/64", "fe80::/64", "10.0.0.0/8"}, ifaces: lan("2001:db8:2:1::6/64")},
		{name: "blocked anyway", allow: []string{old}, deny: []string{"2001:db8:1::/48"}, ifaces: lan("2001:db8:2:1::6/64")},
		{name: "mode any has no list", mode: core.AccessAny, allow: []string{old}, ifaces: lan("2001:db8:2:1::6/64")},
	} {
		m, err := compilePolicy(core.AccessPolicy{Mode: c.mode, Allow: c.allow, Deny: c.deny})
		if err != nil {
			t.Fatal(err)
		}
		e := staleIPv6(m, c.ifaces)
		if e == nil || c.remove == "" {
			if (e == nil) != (c.remove == "") {
				t.Errorf("%s: %+v", c.name, e)
			}
			continue
		}
		if e.ID != ExposureStaleIPv6 || e.Severity != "warn" || !strings.Contains(e.Message, strings.ReplaceAll(c.remove, " ", ", ")) {
			t.Errorf("%s: %+v", c.name, e)
		}
		remove, add, _ := strings.Cut(e.Hint, " ; ")
		if !strings.HasSuffix(remove, ": fileparcel network allow remove "+c.remove) {
			t.Errorf("%s: hint %q", c.name, e.Hint)
		}
		if c.add == "" && add != "" || c.add != "" && !strings.HasSuffix(add, ": fileparcel network allow add "+c.add) {
			t.Errorf("%s: hint %q, want add %q", c.name, e.Hint, c.add)
		}
	}
	if e := staleIPv6(nil, lan("2001:db8:2:1::6/64")); e != nil {
		t.Errorf("no policy: %+v", e)
	}
}

// An allowlist made at the installation is reported once the provider has
// assigned another prefix, is never changed, and the commands of the hint
// settle it.
func TestStaleIPv6AfterAPrefixChange(t *testing.T) {
	env, _ := testEnv(t)
	src := &fakeSource{list: hostList()}
	s := newTestService(t, env, src, "")
	ctx := context.Background()
	stale := func() *core.Exposure {
		if _, err := s.Interfaces(ctx); err != nil { // takes a new snapshot
			t.Fatal(err)
		}
		for _, e := range s.Exposures(ctx) {
			if e.ID == ExposureStaleIPv6 {
				return &e
			}
		}
		return nil
	}
	set := func(allow []string) {
		t.Helper()
		if _, err := s.SetPolicy(ctx, core.SystemPrincipal(core.ViaOffline),
			core.AccessPolicy{Mode: core.AccessAllowlist, Allow: allow}, netip.Addr{}, false); err != nil {
			t.Fatal(err)
		}
	}
	ifs, err := s.Interfaces(ctx)
	if err != nil {
		t.Fatal(err)
	}
	seeded, _ := DefaultAllowlist(ifs, nil)
	const old, now = "2001:db8:f030:b300::/64", "2001:db8:aaaa:100::/64"
	if !slices.Contains(seeded, old) {
		t.Fatalf("the installer allowed %v", seeded)
	}
	set(seeded)
	if e := stale(); e != nil {
		t.Fatalf("right after the installation: %+v", e)
	}
	l := hostList()
	for i := range l {
		if l[i].Name == "eth2" {
			l[i].Addrs = pfx("192.168.1.10/24", "2001:db8:aaaa:100::6/64", "fe80::21a6:f0d3:d370:7841/64")
		}
	}
	src.set(l)
	e := stale()
	if e == nil || !strings.Contains(e.Hint, "allow remove "+old) || !strings.Contains(e.Hint, "allow add "+now) {
		t.Fatalf("after the change: %+v", e)
	}
	if got := s.Policy().Allow; !slices.Equal(got, seeded) || !s.Allowed(netip.MustParseAddr("2001:db8:f030:b300::1")) {
		t.Fatalf("the policy changed by itself: %v", got)
	}
	set(append(slices.DeleteFunc(slices.Clone(seeded), func(x string) bool { return x == old }), now))
	if e := stale(); e != nil {
		t.Fatalf("after the commands: %+v", e)
	}
}
