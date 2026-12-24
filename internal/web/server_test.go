package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/GeorgeAndreouGA/password-share/internal/store"
	assets "github.com/GeorgeAndreouGA/password-share/web"
)

var (
	link   = bytes.Repeat([]byte{1}, 32)
	access = bytes.Repeat([]byte{2}, 32)
)

func newHandler(t *testing.T, base string, rate int, logs io.Writer) http.Handler {
	t.Helper()
	st, err := store.Open(t.TempDir(), 100, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(assets.Files, Options{
		Store: st, Logger: slog.New(slog.NewJSONHandler(logs, nil)), BasePath: base,
		AppName: "Sealed", CreateRate: rate, AccessRate: rate,
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func do(h http.Handler, method, path string, body any, headers ...string) *httptest.ResponseRecorder {
	var r io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		r = strings.NewReader(b)
	default:
		j, _ := json.Marshal(b)
		r = bytes.NewReader(j)
	}
	req := httptest.NewRequest(method, path, r)
	req.Header.Set("Content-Type", "application/json")
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func validCreate() map[string]any {
	l, a := sha256.Sum256(link), sha256.Sum256(access)
	return map[string]any{
		"ciphertext": []byte("sealed"), "iv": make([]byte, 12), "salt": make([]byte, 16),
		"linkHash": l[:], "accessHash": a[:], "passphrase": false,
	}
}

func create(t *testing.T, h http.Handler, base string) string {
	t.Helper()
	rec := do(h, "POST", base+"/api/secrets", validCreate())
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var out struct{ ID string }
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out.ID
}

func TestSecretLifecycle(t *testing.T) {
	for _, base := range []string{"", "/example", "/tools/secrets"} {
		t.Run("base="+base, func(t *testing.T) {
			var logs bytes.Buffer
			h := newHandler(t, base, 100, &logs)
			id := create(t, h, base)
			item := base + "/api/secrets/" + id

			if rec := do(h, "POST", item+"/peek", map[string]any{"linkToken": link}); rec.Code != 200 {
				t.Fatalf("peek: %d %s", rec.Code, rec.Body)
			}
			body := map[string]any{"linkToken": link, "accessToken": access}
			if rec := do(h, "POST", item+"/reveal", body); rec.Code != 200 || !strings.Contains(rec.Body.String(), "c2VhbGVk") {
				t.Fatalf("reveal: %d %s", rec.Code, rec.Body)
			}
			if rec := do(h, "POST", item+"/reveal", body); rec.Code != 404 {
				t.Fatalf("second reveal: %d, want 404", rec.Code)
			}
			if strings.Contains(logs.String(), id) {
				t.Error("secret id appears in the logs")
			}
		})
	}
}

func TestSecretsLastOneHour(t *testing.T) {
	h := newHandler(t, "", 100, io.Discard)
	before := time.Now().Truncate(time.Second)
	rec := do(h, "POST", "/api/secrets", validCreate())
	var out struct{ ExpiresAt time.Time }
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if got := out.ExpiresAt.Sub(before); got < time.Hour || got > time.Hour+time.Minute {
		t.Fatalf("expires after %v, want one hour", got)
	}
}

func TestSubpathRouting(t *testing.T) {
	h := newHandler(t, "/example", 100, io.Discard)

	page := do(h, "GET", "/example/", nil)
	for _, want := range []string{`data-base="/example"`, `href="/example/static/app.css?v=`, `src="/example/static/create.js?v=`} {
		if !strings.Contains(page.Body.String(), want) {
			t.Errorf("page is missing %s", want)
		}
	}
	for path, want := range map[string]int{
		"/example/s/AAAAAAAAAAAAAAAAAAAAAA": 200,
		"/example/static/app.css":           200,
		"/example/static/fonts/OFL.txt":     200,
		"/healthz":                          200,
		"/":                                 404,
		"/static/app.css":                   404,
		"/example/static/":                  404,
		"/example/static/fonts":             404,
		"/example/static/nope.js":           404,
	} {
		if got := do(h, "GET", path, nil).Code; got != want {
			t.Errorf("GET %s = %d, want %d", path, got, want)
		}
	}
	if rec := do(h, "GET", "/example", nil); rec.Code != 301 || rec.Header().Get("Location") != "/example/" {
		t.Errorf("GET /example = %d %q, want a redirect to /example/", rec.Code, rec.Header().Get("Location"))
	}
}

func TestSecurityHeadersOnEveryResponse(t *testing.T) {
	h := newHandler(t, "", 100, io.Discard)
	for _, path := range []string{"/", "/static/app.css", "/nope"} {
		header := do(h, "GET", path, nil).Header()
		for _, name := range []string{"Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy", "X-Frame-Options"} {
			if header.Get(name) == "" {
				t.Errorf("%s: missing %s", path, name)
			}
		}
	}
	if got := do(h, "GET", "/", nil).Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("page Cache-Control = %q", got)
	}
}

func TestRejectsBadInput(t *testing.T) {
	h := newHandler(t, "", 1000, io.Discard)
	with := func(k string, v any) map[string]any {
		m := validCreate()
		m[k] = v
		return m
	}
	cases := []struct {
		name string
		body any
		want int
	}{
		{"short iv", with("iv", make([]byte, 8)), 400},
		{"client-chosen lifetime", with("ttl", 86400), 400},
		{"empty ciphertext", with("ciphertext", []byte{}), 400},
		{"unknown field", with("plaintext", "oops"), 400},
		{"not json", "{", 400},
		{"two documents", `{} {}`, 400},
		{"ciphertext too big", with("ciphertext", make([]byte, maxCiphertext+1)), 413},
		{"body too big", `{"iv":"` + strings.Repeat("A", maxBody) + `"}`, 413},
	}
	for _, c := range cases {
		if got := do(h, "POST", "/api/secrets", c.body).Code; got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
	if got := do(h, "POST", "/api/secrets", validCreate(), "Content-Type", "text/plain").Code; got != 415 {
		t.Errorf("form-style content type: %d, want 415", got)
	}
	if got := do(h, "POST", "/api/secrets", validCreate(), "Sec-Fetch-Site", "cross-site").Code; got != 403 {
		t.Errorf("cross-site request: %d, want 403", got)
	}
}

func TestRateLimitPerClient(t *testing.T) {
	h := newHandler(t, "", 2, io.Discard)
	codes := []int{}
	for range 3 {
		codes = append(codes, do(h, "POST", "/api/secrets", validCreate()).Code)
	}
	if codes[0] != 201 || codes[1] != 201 || codes[2] != 429 {
		t.Fatalf("got %v, want [201 201 429]", codes)
	}
}

func TestClientKey(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.0.0.1:1234"
	req.Header.Set("X-Real-IP", "2001:db8:1:2:aaaa:bbbb:cccc:dddd")

	if got := clientKey(req, false); got != "10.0.0.1" {
		t.Errorf("header must be ignored without a trusted proxy, got %s", got)
	}
	if got := clientKey(req, true); got != "2001:db8:1:2::/64" {
		t.Errorf("got %s, want the /64", got)
	}
}

func TestLimiterRefills(t *testing.T) {
	now := time.Unix(0, 0)
	l := newLimiter(60, func() time.Time { return now })
	for range 60 {
		l.allow("a")
	}
	if l.allow("a") {
		t.Fatal("bucket should be empty")
	}
	now = now.Add(time.Second)
	if !l.allow("a") {
		t.Fatal("one token should be back after a second")
	}
}
