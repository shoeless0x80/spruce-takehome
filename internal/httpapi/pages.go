package httpapi

import (
	"net/http"

	"github.com/shoeless0x80/spruce-takehome/internal/httpapi/web"
)

// The pages take a secret from the URL fragment and then render API data.
// Inline script or style would make a template mistake executable, so the
// policy allows only same-origin files. frame-ancestors none keeps the
// password form out of another site's frame. form-action self keeps a
// submit on this origin. no-referrer is belt and suspenders: a fragment is
// already omitted from Referer, and the policy covers the rest of the URL.
const (
	pageCSP      = "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
	pageNoSniff  = "nosniff"
	pageReferrer = "no-referrer"
)

func (s *server) html(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := web.FS.ReadFile(name)
		if err != nil {
			http.Error(w, "missing page", http.StatusInternalServerError)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", pageCSP)
		h.Set("X-Content-Type-Options", pageNoSniff)
		h.Set("Referrer-Policy", pageReferrer)
		h.Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}
}

func (s *server) asset(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := web.FS.ReadFile(name)
		if err != nil {
			http.Error(w, "missing asset", http.StatusInternalServerError)
			return
		}
		h := w.Header()
		h.Set("X-Content-Type-Options", pageNoSniff)
		h.Set("Content-Type", contentType)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}
}
