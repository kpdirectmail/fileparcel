package tsingress

import (
	"context"
	"path/filepath"
	"testing"

	"fileparcel/internal/core"
	"fileparcel/internal/tslocal"
	"fileparcel/internal/tslocal/tslocaltest"
)

// The TCP backend's entries are removed on a clean stop, so every start has
// to write them again. A hiccup of tailscaled at that moment left the public
// address dead until somebody pressed Re-apply.
func TestStartWriteFailureIsRetried(t *testing.T) {
	h := tcpFunnel(t)
	h.restart()
	h.f.FailNextPost(500, `{"error":"netMap is nil"}`)
	h.attach()
	if st := h.status(); st.Funnel.State != core.IngressStateError {
		t.Fatalf("setup: %s", st.Funnel.State)
	}
	if !h.retryPending() {
		t.Error("no retry is scheduled")
	}
	h.s.autoReconcile(t.Context(), []string{"retry"})
	if st := h.status(); st.Funnel.State != core.IngressStateActive || h.retryPending() || h.marker().State != markerApplied {
		t.Errorf("after the retry: %s %q, marker %+v", st.Funnel.State, st.Funnel.Message, h.marker())
	}
}

// The same with a capability that is missing for the first seconds after
// tailscaled reports Running, and across another restart in that state.
func TestStartCapabilityLate(t *testing.T) {
	h := tcpFunnel(t)
	full := tslocaltest.DefaultNode()
	n := full
	n.CertDomains = nil
	h.f.SetNode(n)
	h.restart()
	h.attach()
	if st := h.status(); st.Funnel.State != core.IngressStateUnavailable || !h.retryPending() || h.marker().entry(core.IngressFunnel) == nil {
		t.Fatalf("without the capability: %s, retry %v, marker %+v", st.Funnel.State, h.retryPending(), h.marker())
	}
	h.restart()
	h.attach()
	h.f.SetNode(full)
	h.s.autoReconcile(t.Context(), []string{"network"})
	if st := h.status(); st.Funnel.State != core.IngressStateActive {
		t.Errorf("once everything is there: %s %q, marker %+v", st.Funnel.State, st.Funnel.Message, h.marker())
	}
}

// When the computer shuts down tailscaled is gone first. That is no failure:
// the entries stay in its configuration and the next start takes them over.
func TestDetachAfterTailscaledIsQuiet(t *testing.T) {
	h := tcpFunnel(t)
	fake := h.s.ts
	h.s.ts = &tslocal.Client{Sockets: []string{filepath.Join(t.TempDir(), "gone.sock")}}
	h.s.Detach(context.Background())
	if n := len(h.audit.withReason(core.ActNetworkFunnel, "suspend_failed")); n != 0 {
		t.Errorf("%d audit entries about it", n)
	}
	h.s.ts = fake
	h.restart()
	h.attach()
	if st := h.status(); st.Funnel.State != core.IngressStateActive {
		t.Errorf("next start: %s", st.Funnel.State)
	}
}
