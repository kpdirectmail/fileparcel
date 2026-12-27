package certs

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"fileparcel/internal/core"
	"fileparcel/internal/events"
)

func (n *fakeNet) setIPs(ips ...string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.ips = nil
	for _, s := range ips {
		n.ips = append(n.ips, netip.MustParseAddr(s))
	}
}

// TestStartKeepsTheCertificate: FileParcel starts before Wi-Fi and Tailscale
// are up. Each step made a new certificate and key, and the one in between
// did not name the address people use.
func TestStartKeepsTheCertificate(t *testing.T) {
	te := newTestEnv(t)
	const lan, ts, name = "192.168.1.10", "100.64.0.10", "files.tail1234.ts.net"
	te.net.setNames("fileparcel.local", "myhost.local", name)
	te.net.setIPs(lan, ts)
	svc := te.initService(t)
	leaf := svc.snapshot().leaf.Leaf
	step := func(what string, same bool, names []string, ips ...string) {
		t.Helper()
		te.net.setNames(names...)
		te.net.setIPs(ips...)
		if err := svc.RenewLocal(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		if got := svc.snapshot().leaf.Leaf; got.Equal(leaf) != same {
			t.Errorf("%s: kept %v, want %v (%v)", what, !same, same, sansOf(got).strings())
		}
		leaf = svc.snapshot().leaf.Leaf
	}
	own := []string{"fileparcel.local", "myhost.local"}
	step("no network yet", true, own)
	step("Wi-Fi", true, own, lan)
	step("Tailscale", true, append(own, name), lan, ts)
	step("another network", false, append(own, name), "10.0.0.7", ts)
	if leaf.VerifyHostname(lan) == nil {
		t.Error("the new certificate still names the address of the old network")
	}
	step("the name is taken", false, append([]string{"fileparcel-2.local"}, own...), "10.0.0.7", ts)
	step("the name is free again", true, own, "10.0.0.7")
	step("a name is gone", false, own[:1], "10.0.0.7")

	// What tls.extra_sans no longer names goes at once.
	te.settings.set(KeyExtraSANs, []string{"10.9.9.9"})
	step("an extra address", false, own[:1], "10.0.0.7")
	te.settings.set(KeyExtraSANs, []string{})
	var p pending
	svc.classify(events.Event{Topic: events.TopicSettingsChanged, Data: core.SettingsChangedEvent{Keys: []string{KeyExtraSANs}}}, &p)
	svc.apply(context.Background(), p)
	if got := svc.snapshot().leaf.Leaf; got.VerifyHostname("10.9.9.9") == nil || got.VerifyHostname("10.0.0.7") != nil {
		t.Errorf("after the setting was emptied: %v", sansOf(got).strings())
	}
}

// TestClockWrongAtStart: a computer that starts in the past makes a
// certificate that has ended long ago once the time is right.
func TestClockWrongAtStart(t *testing.T) {
	te := newTestEnv(t)
	svc := te.initService(t)
	now := te.clock.Now()
	te.clock.add(-5 * 365 * 24 * time.Hour)
	if !svc.leafExpired() {
		t.Error("a certificate from the future counts as valid")
	}
	if err := svc.RenewLocal(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if svc.leafExpired() {
		t.Fatal("setup: the certificate is not valid in the past")
	}
	te.clock.add(now.Sub(te.clock.Now()))
	if !svc.leafExpired() {
		t.Fatal("the certificate from the past counts as valid")
	}
	svc.apply(context.Background(), pending{leaf: true}) // what the loop does then
	if svc.leafExpired() {
		t.Error("no new certificate after the time was corrected")
	}
}
