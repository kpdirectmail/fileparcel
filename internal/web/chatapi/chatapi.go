// Package chatapi owns /api/v1/chat* and /api/v1/announcements*
// (DESIGN §9.4, §8b). F = full (MFA done), E = elevated.
//
//	GET    /chat                                → core.ChatState
//	GET    /chat/people?q=                      → Page[core.ChatPerson]
//	POST   /chat/direct                         core.ChatDirectInput → core.ChatConversation
//	POST   /chat/identity                       core.ChatIdentityInput → core.ChatIdentity (E when it replaces keys)
//	PATCH  /chat/identity                       core.ChatLocksInput
//	POST   /chat/identity/unlock                core.ChatUnlockInput → core.ChatUnlocked
//	GET    /chat/conversations/{id}             → core.ChatDetail
//	PATCH  /chat/conversations/{id}             core.ChatConversationInput → core.ChatConversation
//	POST   /chat/conversations/{id}/epochs      core.ChatEpochInput → core.ChatEpoch
//	GET    /chat/conversations/{id}/messages    ?before=|after=&limit= → core.ChatMessages
//	POST   /chat/conversations/{id}/messages    core.ChatMessageInput → core.ChatMessage
//	DELETE /chat/messages/{id}
//
//	GET    /announcements                       ?all=1 (administrators) → core.AnnouncementList
//	POST   /announcements                       core.AnnouncementInput → core.Announcement
//	PATCH  /announcements/{id}                  core.AnnouncementInput → core.Announcement
//	DELETE /announcements/{id}
//	POST   /announcements/read                  core.IDsInput
//
// Messages are for people: API tokens are refused on /chat*. Announcements
// take tokens with the admin scope (the command line on another computer).
// Who may see or write what is decided by the service on every call.
package chatapi

import (
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"fileparcel/internal/app"
	"fileparcel/internal/core"
	"fileparcel/internal/notify"
	"fileparcel/internal/web/httpx"
	"fileparcel/internal/web/mw"
)

type handlers struct{ d *app.Deps }

// Body limits: a message is at most 32 KiB of ciphertext (base64: 44 KiB),
// keys for 2000 people about 400 KiB.
const (
	smallBody   = 64 << 10
	messageBody = 96 << 10
)

// Mount registers this package's routes on the /api/v1 router.
func Mount(api chi.Router, d *app.Deps) {
	h := &handlers{d: d}
	api.Group(func(r chi.Router) {
		r.Use(mw.NoStore, h.ready, mw.RequireFull)
		r.Group(func(r chi.Router) {
			r.Use(noTokens)
			r.Get("/chat", h.state)
			r.Get("/chat/people", h.people)
			r.Post("/chat/direct", h.direct)
			r.Post("/chat/identity", h.setIdentity)
			r.Patch("/chat/identity", h.changeLocks)
			r.Post("/chat/identity/unlock", h.unlock)
			r.Get("/chat/conversations/{id}", h.conversation)
			r.Patch("/chat/conversations/{id}", h.update)
			r.Post("/chat/conversations/{id}/epochs", h.newEpoch)
			r.Get("/chat/conversations/{id}/messages", h.messages)
			r.Post("/chat/conversations/{id}/messages", h.send)
			r.Delete("/chat/messages/{id}", h.deleteMessage)
		})
		r.Group(func(r chi.Router) {
			r.Use(mw.RequireScope(core.ScopeAdmin))
			r.Get("/announcements", h.announcements)
			r.Post("/announcements", h.announce)
			r.Post("/announcements/read", h.readAnnouncements)
			r.Patch("/announcements/{id}", h.updateAnnouncement)
			r.Delete("/announcements/{id}", h.deleteAnnouncement)
		})
	})
}

func (h *handlers) ready(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.d == nil || h.d.Env == nil || h.d.Chat == nil || h.d.Announcements == nil {
			httpx.Error(w, r, core.Errorf(core.ErrUnavailable, "messages are not available"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// noTokens refuses API tokens: a token that leaks must not read or write in
// its owner's name.
func noTokens(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := mw.Principal(r); p != nil && p.Via == core.ViaToken {
			httpx.Error(w, r, core.Errorf(core.ErrForbidden, "API tokens cannot use messages"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// answer writes v, or err.
func answer[T any](w http.ResponseWriter, r *http.Request, status int, v T, err error) {
	if err != nil {
		httpx.Error(w, r, err)
		return
	}
	httpx.JSON(w, status, v)
}

func done(w http.ResponseWriter, r *http.Request, err error) {
	if err != nil {
		httpx.Error(w, r, err)
		return
	}
	httpx.NoContent(w)
}

// with decodes the body into a T of at most max bytes and runs f.
func with[T any](w http.ResponseWriter, r *http.Request, max int64, f func(in T)) {
	in, err := httpx.Decode[T](r, max)
	if err != nil {
		httpx.Error(w, r, err)
		return
	}
	f(in)
}

func (h *handlers) state(w http.ResponseWriter, r *http.Request) {
	v, err := h.d.Chat.State(r.Context(), mw.Principal(r))
	answer(w, r, http.StatusOK, v, err)
}

func (h *handlers) people(w http.ResponseWriter, r *http.Request) {
	v, err := h.d.Chat.People(r.Context(), mw.Principal(r), r.URL.Query().Get("q"))
	answer(w, r, http.StatusOK, core.NewPage(v, ""), err)
}

func (h *handlers) direct(w http.ResponseWriter, r *http.Request) {
	with(w, r, smallBody, func(in core.ChatDirectInput) {
		v, err := h.d.Chat.Direct(r.Context(), mw.Principal(r), in.UserID)
		answer(w, r, http.StatusOK, v, err)
	})
}

func (h *handlers) setIdentity(w http.ResponseWriter, r *http.Request) {
	with(w, r, smallBody, func(in core.ChatIdentityInput) {
		p := mw.Principal(r)
		v, err := h.d.Chat.SetIdentity(r.Context(), p, in)
		if err == nil && in.Replace != "" {
			h.alertNewKeys(r, p)
		}
		answer(w, r, http.StatusCreated, v, err)
	})
}

// alertNewKeys e-mails the account that its keys for private messages were
// replaced (best effort, like the alerts of meapi): who did that from an open
// session receives what others write to the account from now on.
func (h *handlers) alertNewKeys(r *http.Request, p *core.Principal) {
	d := h.d
	if d.Notify == nil || d.Users == nil || !d.Notify.Enabled() {
		return
	}
	u, err := d.Users.Get(r.Context(), p.UserID)
	if err != nil || u == nil || u.Email == "" {
		return
	}
	data := map[string]any{"kind": notify.AlertMessageKeys, "username": u.Username}
	if p.IP.IsValid() {
		data["ip"] = p.IP.String()
	}
	if err := d.Notify.Send(r.Context(), []string{u.Email}, notify.TemplateSecurityAlert, data); err != nil && d.Log != nil {
		d.Log.Warn("chatapi: security alert not sent", "user", u.ID, "err", err)
	}
}

func (h *handlers) changeLocks(w http.ResponseWriter, r *http.Request) {
	with(w, r, smallBody, func(in core.ChatLocksInput) {
		done(w, r, h.d.Chat.ChangeLocks(r.Context(), mw.Principal(r), in))
	})
}

func (h *handlers) unlock(w http.ResponseWriter, r *http.Request) {
	with(w, r, smallBody, func(in core.ChatUnlockInput) {
		v, err := h.d.Chat.Unlock(r.Context(), mw.Principal(r), in)
		answer(w, r, http.StatusOK, v, err)
	})
}

func (h *handlers) conversation(w http.ResponseWriter, r *http.Request) {
	v, err := h.d.Chat.Conversation(r.Context(), mw.Principal(r), chi.URLParam(r, "id"))
	answer(w, r, http.StatusOK, v, err)
}

func (h *handlers) update(w http.ResponseWriter, r *http.Request) {
	with(w, r, smallBody, func(in core.ChatConversationInput) {
		v, err := h.d.Chat.Update(r.Context(), mw.Principal(r), chi.URLParam(r, "id"), in)
		answer(w, r, http.StatusOK, v, err)
	})
}

func (h *handlers) newEpoch(w http.ResponseWriter, r *http.Request) {
	with(w, r, 0, func(in core.ChatEpochInput) {
		v, err := h.d.Chat.NewEpoch(r.Context(), mw.Principal(r), chi.URLParam(r, "id"), in)
		answer(w, r, http.StatusCreated, v, err)
	})
}

// seqParam reads a sequence number from the query (0 when absent).
func seqParam(r *http.Request, name string) (int64, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, core.Invalid(name, "expected a number")
	}
	return n, nil
}

func (h *handlers) messages(w http.ResponseWriter, r *http.Request) {
	var q core.ChatMessagesQuery
	for name, to := range map[string]*int64{"before": &q.Before, "after": &q.After} {
		n, err := seqParam(r, name)
		if err != nil {
			httpx.Error(w, r, err)
			return
		}
		*to = n
	}
	limit, err := seqParam(r, "limit")
	if err != nil {
		httpx.Error(w, r, err)
		return
	}
	q.Limit = int(min(limit, 1000))
	v, err := h.d.Chat.Messages(r.Context(), mw.Principal(r), chi.URLParam(r, "id"), q)
	answer(w, r, http.StatusOK, v, err)
}

func (h *handlers) send(w http.ResponseWriter, r *http.Request) {
	with(w, r, messageBody, func(in core.ChatMessageInput) {
		v, err := h.d.Chat.Send(r.Context(), mw.Principal(r), chi.URLParam(r, "id"), in)
		answer(w, r, http.StatusCreated, v, err)
	})
}

func (h *handlers) deleteMessage(w http.ResponseWriter, r *http.Request) {
	done(w, r, h.d.Chat.DeleteMessage(r.Context(), mw.Principal(r), chi.URLParam(r, "id")))
}

func (h *handlers) announcements(w http.ResponseWriter, r *http.Request) {
	q := core.AnnouncementQuery{PageReq: httpx.PageReq(r)}
	if v := r.URL.Query().Get("all"); v != "" {
		all, err := strconv.ParseBool(v)
		if err != nil {
			httpx.Error(w, r, core.Invalid("all", "expected true or false"))
			return
		}
		q.All = all
	}
	v, err := h.d.Announcements.ListAnnouncements(r.Context(), mw.Principal(r), q)
	answer(w, r, http.StatusOK, v, err)
}

func (h *handlers) announce(w http.ResponseWriter, r *http.Request) {
	with(w, r, smallBody, func(in core.AnnouncementInput) {
		v, err := h.d.Announcements.CreateAnnouncement(r.Context(), mw.Principal(r), in)
		answer(w, r, http.StatusCreated, v, err)
	})
}

func (h *handlers) updateAnnouncement(w http.ResponseWriter, r *http.Request) {
	with(w, r, smallBody, func(in core.AnnouncementInput) {
		v, err := h.d.Announcements.UpdateAnnouncement(r.Context(), mw.Principal(r), chi.URLParam(r, "id"), in)
		answer(w, r, http.StatusOK, v, err)
	})
}

func (h *handlers) deleteAnnouncement(w http.ResponseWriter, r *http.Request) {
	done(w, r, h.d.Announcements.DeleteAnnouncement(r.Context(), mw.Principal(r), chi.URLParam(r, "id")))
}

func (h *handlers) readAnnouncements(w http.ResponseWriter, r *http.Request) {
	with(w, r, smallBody, func(in core.IDsInput) {
		done(w, r, h.d.Announcements.ReadAnnouncements(r.Context(), mw.Principal(r), in.IDs))
	})
}
