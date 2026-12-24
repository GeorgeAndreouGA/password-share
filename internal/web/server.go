// Package web serves the pages and the JSON API.
package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/GeorgeAndreouGA/password-share/internal/store"
)

const (
	// The browser limits secrets to 10,000 characters, at most 30,000 bytes
	// of UTF-8. Padding and the GCM tag fit well inside this.
	maxCiphertext = 32 * 1024
	maxBody       = 64 * 1024

	ivBytes    = 12
	saltBytes  = 16
	tokenBytes = 32
)

// Lifetimes a sender can choose, in seconds.
var lifetimes = map[int]bool{3600: true, 86400: true, 604800: true}

// Options configures the handler.
type Options struct {
	Store      *store.Store
	Logger     *slog.Logger
	BasePath   string // "" or "/something", no trailing slash
	AppName    string
	TrustProxy bool // take the client address from X-Real-IP
	CreateRate int  // new secrets per minute per client
	AccessRate int  // peek, reveal and destroy per minute per client
}

type server struct {
	Options
	static  fs.FS
	version string
	pages   map[string][]byte
	create  *limiter
	access  *limiter
}

// New returns the application's HTTP handler.
func New(files fs.FS, o Options) (http.Handler, error) {
	static, err := fs.Sub(files, "static")
	if err != nil {
		return nil, err
	}
	version, err := fingerprint(static)
	if err != nil {
		return nil, err
	}
	s := &server{
		Options: o,
		static:  static,
		version: version,
		pages:   map[string][]byte{},
		create:  newLimiter(o.CreateRate, time.Now),
		access:  newLimiter(o.AccessRate, time.Now),
	}

	for _, name := range []string{"create", "reveal"} {
		t, err := template.ParseFS(files, "templates/layout.html", "templates/"+name+".html")
		if err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		data := map[string]string{"Base": o.BasePath, "AppName": o.AppName, "Version": version}
		if err := t.ExecuteTemplate(&buf, "layout", data); err != nil {
			return nil, err
		}
		s.pages[name] = buf.Bytes()
	}

	base := o.BasePath
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("GET "+base+"/{$}", s.page("create"))
	mux.HandleFunc("GET "+base+"/s/{id}", s.page("reveal"))
	mux.HandleFunc("GET "+base+"/static/{file...}", s.asset)
	mux.HandleFunc("POST "+base+"/api/secrets", s.limited(s.create, s.createSecret))
	mux.HandleFunc("POST "+base+"/api/secrets/{id}/peek", s.limited(s.access, s.peek))
	mux.HandleFunc("POST "+base+"/api/secrets/{id}/reveal", s.limited(s.access, s.reveal))
	mux.HandleFunc("POST "+base+"/api/secrets/{id}/destroy", s.limited(s.access, s.destroy))
	if base != "" {
		mux.Handle("GET "+base, http.RedirectHandler(base+"/", http.StatusMovedPermanently))
	}

	// Reject cross-site POSTs from browsers as a second line of defence; the
	// API also requires a JSON content type, which forces a CORS preflight.
	return s.observe(securityHeaders(http.NewCrossOriginProtection().Handler(mux))), nil
}

func fingerprint(static fs.FS) (string, error) {
	h := sha256.New()
	err := fs.WalkDir(static, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(static, p)
		if err != nil {
			return err
		}
		h.Write([]byte(p))
		h.Write(b)
		return nil
	})
	return hex.EncodeToString(h.Sum(nil))[:12], err
}

func securityHeaders(next http.Handler) http.Handler {
	const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; " +
		"font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; " +
		"frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cross-Origin-Embedder-Policy", "require-corp")
		h.Set("X-Robots-Tag", "noindex, nofollow, noarchive")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// observe logs one line per request and turns panics into 500s. It logs the
// route pattern, never the path, so secret ids stay out of the logs.
func (s *server) observe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			if p := recover(); p != nil {
				s.Logger.Error("panic", "route", r.Pattern, "panic", p)
				writeError(rec, http.StatusInternalServerError, "internal")
			}
			if r.URL.Path != "/healthz" {
				s.Logger.Info("request", "method", r.Method, "route", r.Pattern,
					"status", rec.status, "ms", time.Since(start).Milliseconds())
			}
		}()
		next.ServeHTTP(rec, r)
	})
}

func (s *server) health(w http.ResponseWriter, _ *http.Request) {
	if err := s.Store.Ready(); err != nil {
		s.Logger.Error("data directory not writable", "error", err)
		writeError(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	io.WriteString(w, "ok\n")
}

func (s *server) page(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(s.pages[name])
	}
}

var contentTypes = map[string]string{
	".css":   "text/css; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".svg":   "image/svg+xml",
	".woff2": "font/woff2",
	".txt":   "text/plain; charset=utf-8",
}

func (s *server) asset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	ctype, known := contentTypes[path.Ext(name)]
	if !known || !fs.ValidPath(name) {
		http.NotFound(w, r)
		return
	}
	b, err := fs.ReadFile(s.static, name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	switch {
	case r.URL.Query().Get("v") == s.version:
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	case strings.HasPrefix(name, "fonts/"):
		w.Header().Set("Cache-Control", "public, max-age=604800")
	default:
		w.Header().Set("Cache-Control", "no-cache")
	}
	w.Header().Set("Content-Type", ctype)
	w.Write(b)
}

func (s *server) limited(l *limiter, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !l.allow(clientKey(r, s.TrustProxy)) {
			s.Logger.Warn("rate limited", "route", r.Pattern)
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusTooManyRequests, "rate_limited")
			return
		}
		next(w, r)
	}
}

type createRequest struct {
	Ciphertext []byte `json:"ciphertext"`
	IV         []byte `json:"iv"`
	Salt       []byte `json:"salt"`
	LinkHash   []byte `json:"linkHash"`
	AccessHash []byte `json:"accessHash"`
	Passphrase bool   `json:"passphrase"`
	TTL        int    `json:"ttl"`
}

type tokenRequest struct {
	LinkToken   []byte `json:"linkToken"`
	AccessToken []byte `json:"accessToken,omitempty"`
}

func (s *server) createSecret(w http.ResponseWriter, r *http.Request) {
	var req createRequest
	if !readJSON(w, r, &req) {
		return
	}
	switch {
	case len(req.Ciphertext) > maxCiphertext:
		writeError(w, http.StatusRequestEntityTooLarge, "too_large")
		return
	case len(req.Ciphertext) == 0, len(req.IV) != ivBytes, len(req.Salt) != saltBytes,
		len(req.LinkHash) != sha256.Size, len(req.AccessHash) != sha256.Size, !lifetimes[req.TTL]:
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	expires := time.Now().UTC().Add(time.Duration(req.TTL) * time.Second).Truncate(time.Second)
	id, err := s.Store.Create(store.Secret{
		Ciphertext: req.Ciphertext, IV: req.IV, Salt: req.Salt,
		LinkHash: req.LinkHash, AccessHash: req.AccessHash,
		Passphrase: req.Passphrase, ExpiresAt: expires,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.Logger.Info("secret created", "ttl", req.TTL, "passphrase", req.Passphrase)
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "expiresAt": expires})
}

func (s *server) peek(w http.ResponseWriter, r *http.Request) {
	var req tokenRequest
	if !readJSON(w, r, &req) {
		return
	}
	sec, err := s.Store.Peek(r.PathValue("id"), req.LinkToken)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"salt": sec.Salt, "passphrase": sec.Passphrase, "expiresAt": sec.ExpiresAt,
	})
}

func (s *server) reveal(w http.ResponseWriter, r *http.Request) {
	var req tokenRequest
	if !readJSON(w, r, &req) {
		return
	}
	if len(req.AccessToken) != tokenBytes {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	sec, err := s.Store.Claim(r.PathValue("id"), req.LinkToken, req.AccessToken)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.Logger.Info("secret revealed and deleted")
	writeJSON(w, http.StatusOK, map[string]any{"ciphertext": sec.Ciphertext, "iv": sec.IV})
}

func (s *server) destroy(w http.ResponseWriter, r *http.Request) {
	var req tokenRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.Store.Destroy(r.PathValue("id"), req.LinkToken); err != nil {
		s.fail(w, r, err)
		return
	}
	s.Logger.Info("secret destroyed by link holder")
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) fail(w http.ResponseWriter, r *http.Request, err error) {
	var wrong *store.WrongPassphraseError
	switch {
	case errors.As(err, &wrong):
		s.Logger.Warn("wrong passphrase", "attemptsLeft", wrong.Left)
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error": "wrong_passphrase", "attemptsLeft": wrong.Left,
		})
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found")
	case errors.Is(err, store.ErrFull):
		s.Logger.Warn("store full")
		writeError(w, http.StatusServiceUnavailable, "full")
	default:
		s.Logger.Error("request failed", "route", r.Pattern, "error", err)
		writeError(w, http.StatusInternalServerError, "internal")
	}
}

// readJSON decodes a small, strictly shaped JSON body. It writes the error
// response itself and reports whether the handler should continue.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || ct != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "bad_request")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil {
		if _, extra := dec.Token(); extra != io.EOF {
			err = errors.New("trailing data")
		}
	}
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig):
		writeError(w, http.StatusRequestEntityTooLarge, "too_large")
	case err != nil:
		writeError(w, http.StatusBadRequest, "bad_request")
	}
	return err == nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]any{"error": code})
}
