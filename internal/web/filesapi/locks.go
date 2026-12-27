package filesapi

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"fileparcel/internal/core"
	"fileparcel/internal/web/httpx"
	"fileparcel/internal/web/mw"
)

// Password locks on files and folders (DESIGN §7.9). The password travels
// only in request bodies (core.Secret keeps it out of logs) and an opened
// lock belongs to the session or token that sent it.

// locks returns the lock service, or nil (→ 503) when it is not wired.
func (h *handlers) locks(w http.ResponseWriter, r *http.Request) core.FileLocks {
	f := h.files(w, r)
	if f == nil {
		return nil
	}
	l, ok := f.(core.FileLocks)
	if !ok {
		httpx.Error(w, r, core.Wrap(core.ErrUnavailable, "password locks are not available", nil))
		return nil
	}
	return l
}

func (h *handlers) getLock(w http.ResponseWriter, r *http.Request) {
	l := h.locks(w, r)
	if l == nil {
		return
	}
	nl, err := l.NodeLock(r.Context(), mw.Principal(r), chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, r, err)
		return
	}
	httpx.OK(w, nl)
}

func (h *handlers) setLock(w http.ResponseWriter, r *http.Request) {
	in, err := httpx.Decode[core.LockInput](r, maxJSONBody)
	if err != nil {
		httpx.Error(w, r, err)
		return
	}
	l := h.locks(w, r)
	if l == nil {
		return
	}
	n, err := l.SetNodeLock(r.Context(), mw.Principal(r), chi.URLParam(r, "id"), in)
	if err != nil {
		httpx.Error(w, r, err)
		return
	}
	httpx.OK(w, n)
}

func (h *handlers) updateLock(w http.ResponseWriter, r *http.Request) {
	in, err := httpx.Decode[core.LockUpdate](r, maxJSONBody)
	if err != nil {
		httpx.Error(w, r, err)
		return
	}
	l := h.locks(w, r)
	if l == nil {
		return
	}
	nl, err := l.UpdateNodeLock(r.Context(), mw.Principal(r), chi.URLParam(r, "id"), in)
	if err != nil {
		httpx.Error(w, r, err)
		return
	}
	httpx.OK(w, nl)
}

func (h *handlers) openLock(w http.ResponseWriter, r *http.Request) {
	in, err := httpx.Decode[core.LockPassword](r, maxJSONBody)
	if err != nil {
		httpx.Error(w, r, err)
		return
	}
	l := h.locks(w, r)
	if l == nil {
		return
	}
	nl, err := l.OpenNodeLock(r.Context(), mw.Principal(r), chi.URLParam(r, "id"), in.Password.Reveal())
	if err != nil {
		httpx.Error(w, r, err)
		return
	}
	httpx.OK(w, nl)
}

func (h *handlers) closeLock(w http.ResponseWriter, r *http.Request) {
	l := h.locks(w, r)
	if l == nil {
		return
	}
	if err := l.CloseNodeLock(r.Context(), mw.Principal(r), chi.URLParam(r, "id")); err != nil {
		httpx.Error(w, r, err)
		return
	}
	httpx.NoContent(w)
}

func (h *handlers) removeLock(w http.ResponseWriter, r *http.Request) {
	in, err := httpx.Decode[core.LockPassword](r, maxJSONBody)
	if err != nil {
		httpx.Error(w, r, err)
		return
	}
	l := h.locks(w, r)
	if l == nil {
		return
	}
	n, err := l.RemoveNodeLock(r.Context(), mw.Principal(r), chi.URLParam(r, "id"), in.Password.Reveal())
	if err != nil {
		httpx.Error(w, r, err)
		return
	}
	httpx.OK(w, n)
}
