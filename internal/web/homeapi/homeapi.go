// Package homeapi serves the home screen (DESIGN §8c):
//
//	GET /home → core.HomePage
//
// Browser sessions and the admin socket only: the notifications name files,
// people and sign-in problems, which a leaked API token must not reveal.
package homeapi

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"fileparcel/internal/app"
	"fileparcel/internal/core"
	"fileparcel/internal/homepage"
	"fileparcel/internal/web/httpx"
	"fileparcel/internal/web/mw"
)

// Mount registers this package's routes on the /api/v1 router.
func Mount(api chi.Router, d *app.Deps) {
	api.With(mw.NoStore, mw.RequireFull, noTokens).Get("/home", func(w http.ResponseWriter, r *http.Request) {
		if d == nil || d.Env == nil || d.DB == nil || d.Settings == nil {
			httpx.Error(w, r, core.Errorf(core.ErrUnavailable, "the home screen is not available"))
			return
		}
		h, err := homepage.New(d.Env, d.Files).Page(r.Context(), mw.Principal(r))
		if err != nil {
			httpx.Error(w, r, err)
			return
		}
		httpx.OK(w, h)
	})
}

func noTokens(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := mw.Principal(r); p != nil && p.Via == core.ViaToken {
			httpx.Error(w, r, core.Errorf(core.ErrForbidden, "API tokens cannot read the home screen"))
			return
		}
		next.ServeHTTP(w, r)
	})
}
