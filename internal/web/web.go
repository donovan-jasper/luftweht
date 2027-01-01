// Package web serves the team dashboard: a JSON API over core.Reader and the
// static pages that use it. Every route except login and the static files needs
// a session.
//
// All text that was scanned or imported is untrusted. It leaves this package
// only as JSON (which the page writes with textContent), as neutralised CSV, as
// an escaped HTML file to download, or as host names that pass a strict check.
package web

import (
	"embed"
	"encoding/json"
	"log"
	"mime"
	"net/http"
	"sync"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
)

//go:embed static/index.html static/app.js static/style.css
var static embed.FS

// Options configures the dashboard.
type Options struct {
	Engagement    string // shown on the page; falls back to the store's name
	SecureCookies bool   // set whenever the dashboard is served over HTTPS
}

// contentSecurityPolicy allows only this server's own script and style files.
const contentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; " +
	"img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

const (
	maxLoginBody = 8 << 10
	maxBody      = 64 << 10
)

type server struct {
	store core.Reader
	opts  Options
	mux   *http.ServeMux
	now   func() time.Time

	mu       sync.Mutex
	sessions map[[32]byte]session
	throttle throttle
	hashing  chan struct{} // limits concurrent argon2 runs, which are memory hungry
	feed     feed          // wakes the open streams
}

// New returns the dashboard handler. Sessions live in memory, so a restart
// signs everyone out.
func New(store core.Reader, o Options) http.Handler {
	s := &server{
		store:    store,
		opts:     o,
		mux:      http.NewServeMux(),
		now:      time.Now,
		sessions: map[[32]byte]session{},
		throttle: throttle{buckets: map[string]*bucket{}},
		hashing:  make(chan struct{}, 4),
		feed:     feed{version: store.Version, every: watchEvery, ping: pingEvery, clients: map[chan struct{}]bool{}},
	}

	s.mux.HandleFunc("GET /{$}", serveStatic("index.html", "text/html; charset=utf-8"))
	s.mux.HandleFunc("GET /app.js", serveStatic("app.js", "text/javascript; charset=utf-8"))
	s.mux.HandleFunc("GET /style.css", serveStatic("style.css", "text/css; charset=utf-8"))

	s.mux.HandleFunc("POST /api/login", s.login)
	s.handle("POST /api/logout", s.logout)
	s.handle("GET /api/me", s.me)
	s.handle("GET /api/stream", s.stream)
	s.handle("GET /api/summary", s.summary)
	s.handle("GET /api/subnets", s.subnets)
	s.handle("GET /api/hosts", s.hosts)
	s.handle("GET /api/hosts/{addr}", s.host)
	s.handle("POST /api/hosts/{addr}/notes", s.addNote)
	s.handle("GET /api/services", s.services)
	s.handle("GET /api/events", s.events)
	s.handle("POST /api/pause", s.pause)
	s.handle("GET /api/export.csv", s.exportCSV)
	s.handle("GET /api/export.json", s.exportJSON)
	s.handle("GET /api/export.hosts", s.exportFile("hosts", "text/plain; charset=utf-8", "-hosts.txt"))
	s.handle("GET /api/export.hosts-command", s.exportFile("hosts-command", "text/plain; charset=utf-8", ""))
	s.handle("GET /api/export.report", s.exportFile("report", "text/html; charset=utf-8", "-report.html"))
	s.handle("/api/", func(w http.ResponseWriter, _ *http.Request, _ user) {
		fail(w, http.StatusNotFound, "not found")
	})
	return s
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", contentSecurityPolicy)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
	s.mux.ServeHTTP(w, r)
}

func serveStatic(name, contentType string) http.HandlerFunc {
	body, err := static.ReadFile("static/" + name)
	if err != nil {
		panic(err) // embedded at build time
	}
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.Write(body)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("web: write response: %v", err)
	}
}

func fail(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

// broken reports a server-side failure without telling the client the details.
func broken(w http.ResponseWriter, err error) {
	log.Printf("web: %v", err)
	fail(w, http.StatusInternalServerError, "the dashboard could not read or write its database")
}

func isJSON(r *http.Request) bool {
	t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && t == "application/json"
}

// readJSON decodes a small request body into v and answers 400 if it cannot.
func readJSON(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(v); err != nil {
		fail(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	return true
}

func (s *server) audit(user, action string) {
	if err := s.store.Audit(user, action); err != nil {
		log.Printf("web: audit %q by %q: %v", action, user, err)
	}
}
