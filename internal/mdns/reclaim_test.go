package mdns

import (
	"context"
	"errors"
	"testing"
	"time"

	"fileparcel/internal/core"
	"fileparcel/internal/events"
)

// TestConfiguredNameComesBack: a name that was taken for a moment (by a
// second server that is gone, or by stale records after a restart) was given
// up for good.
func TestConfiguredNameComesBack(t *testing.T) {
	for how, wait := range map[string]time.Duration{"after a while": 50 * time.Millisecond, "network": 200 * time.Millisecond, "avahi restarts": time.Hour} {
		t.Run(how, func(t *testing.T) {
			h := newHarness(t)
			h.svc.reclaimMin, h.svc.reclaimMax = wait, time.Hour
			h.svc.detect = func(context.Context) string { return BackendAvahi }
			h.svc.recheck = 20 * time.Millisecond
			if err := h.svc.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			h.waitState(core.MDNSPublished, "fileparcel.local")
			b := h.backend(0)

			// avahi-daemon restarts; at that moment the name looks taken once.
			b.mu.Lock()
			b.collide["fileparcel"] = true
			b.mu.Unlock()
			b.emit(backendEvent{gen: currentGen(h), state: core.MDNSError, err: errors.New("avahi-daemon restarted")})
			h.waitState(core.MDNSPublished, "fileparcel-2.local")
			// From now on nobody else uses fileparcel.local.
			b.mu.Lock()
			b.collide["fileparcel"] = false
			b.mu.Unlock()

			switch how {
			case "after a while":
			case "network":
				ifs := lanIfs()
				ifs[1] = ni("eth2", core.IfLAN, true, "192.168.1.3/24")
				h.net.set(ifs)
				h.env.Bus.Publish(events.Event{Topic: events.TopicNetworkChanged})
			case "avahi restarts":
				b.emit(backendEvent{gen: currentGen(h), state: core.MDNSError, err: errors.New("avahi-daemon restarted")})
			}
			h.waitState(core.MDNSPublished, "fileparcel.local")
		})
	}
}
