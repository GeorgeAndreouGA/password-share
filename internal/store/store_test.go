package store

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var (
	linkToken   = []byte("link-token-0123456789-0123456789")
	accessToken = []byte("access-token-0123456789-01234567")
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newStore(t *testing.T, max int) (*Store, *clock) {
	t.Helper()
	c := &clock{t: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
	s, err := Open(filepath.Join(t.TempDir(), "data"), max, c.now)
	if err != nil {
		t.Fatal(err)
	}
	return s, c
}

func sample(c *clock) Secret {
	l, a := sha256.Sum256(linkToken), sha256.Sum256(accessToken)
	return Secret{
		Ciphertext: []byte("ciphertext"), IV: []byte("iv"), Salt: []byte("salt"),
		LinkHash: l[:], AccessHash: a[:], ExpiresAt: c.t.Add(time.Hour),
	}
}

func mustCreate(t *testing.T, s *Store, c *clock) string {
	t.Helper()
	id, err := s.Create(sample(c))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestClaimOnlyOnce(t *testing.T) {
	s, c := newStore(t, 10)
	id := mustCreate(t, s, c)

	got, err := s.Claim(id, linkToken, accessToken)
	if err != nil || string(got.Ciphertext) != "ciphertext" {
		t.Fatalf("first claim: %q, %v", got.Ciphertext, err)
	}
	if _, err := s.Claim(id, linkToken, accessToken); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second claim: want ErrNotFound, got %v", err)
	}
}

func TestConcurrentClaimsHaveOneWinner(t *testing.T) {
	s, c := newStore(t, 10)
	id := mustCreate(t, s, c)

	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if _, err := s.Claim(id, linkToken, accessToken); err == nil {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("want exactly 1 successful claim, got %d", wins.Load())
	}
}

func TestExpiredSecretIsGone(t *testing.T) {
	s, c := newStore(t, 10)
	id := mustCreate(t, s, c)
	c.t = c.t.Add(time.Hour) // exactly at expiry counts as expired

	if _, err := s.Claim(id, linkToken, accessToken); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
	if _, err := os.Stat(s.path(id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired file should be deleted, stat: %v", err)
	}
}

func TestWrongPassphraseIsLimited(t *testing.T) {
	s, c := newStore(t, 10)
	id := mustCreate(t, s, c)

	for want := MaxAttempts - 1; want >= 0; want-- {
		_, err := s.Claim(id, linkToken, []byte("wrong"))
		var wp *WrongPassphraseError
		if !errors.As(err, &wp) || wp.Left != want {
			t.Fatalf("want %d attempts left, got %v", want, err)
		}
	}
	if _, err := s.Claim(id, linkToken, accessToken); !errors.Is(err, ErrNotFound) {
		t.Fatalf("secret should be destroyed, got %v", err)
	}
}

// Someone who only saw the id (in a server log, say) must not be able to
// burn attempts, read details or destroy the secret.
func TestIDAloneCanDoNothing(t *testing.T) {
	s, c := newStore(t, 10)
	id := mustCreate(t, s, c)

	for range MaxAttempts + 3 {
		if _, err := s.Claim(id, []byte("guess"), accessToken); !errors.Is(err, ErrNotFound) {
			t.Fatalf("claim: %v", err)
		}
	}
	if _, err := s.Peek(id, []byte("guess")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("peek: %v", err)
	}
	if err := s.Destroy(id, []byte("guess")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("destroy: %v", err)
	}
	if _, err := s.Claim(id, linkToken, accessToken); err != nil {
		t.Fatalf("real holder should still succeed: %v", err)
	}
}

func TestDestroy(t *testing.T) {
	s, c := newStore(t, 10)
	id := mustCreate(t, s, c)
	if err := s.Destroy(id, linkToken); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Peek(id, linkToken); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestHostileIDsAreRejected(t *testing.T) {
	s, _ := newStore(t, 10)
	for _, id := range []string{"", "..", "../../etc/passwd", "a/b", "AAAAAAAAAAAAAAAAAAAAA/"} {
		if _, err := s.Claim(id, linkToken, accessToken); !errors.Is(err, ErrNotFound) {
			t.Errorf("%q: want ErrNotFound, got %v", id, err)
		}
	}
}

func TestCapacityAndSweep(t *testing.T) {
	s, c := newStore(t, 2)
	mustCreate(t, s, c)
	mustCreate(t, s, c)
	if _, err := s.Create(sample(c)); !errors.Is(err, ErrFull) {
		t.Fatalf("want ErrFull, got %v", err)
	}
	c.t = c.t.Add(2 * time.Hour)
	if n, err := s.Sweep(); err != nil || n != 2 {
		t.Fatalf("sweep: %d, %v", n, err)
	}
	mustCreate(t, s, c)
}

func TestFilePermissionsAndRestart(t *testing.T) {
	s, c := newStore(t, 10)
	id := mustCreate(t, s, c)

	info, err := os.Stat(s.path(id))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("secret file mode = %v, want 0600", info.Mode().Perm())
	}
	dir, err := os.Stat(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	if dir.Mode().Perm() != 0o700 {
		t.Errorf("data dir mode = %v, want 0700", dir.Mode().Perm())
	}

	leftover := filepath.Join(s.dir, tmpPrefix+"123")
	if err := os.WriteFile(leftover, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(s.dir, 1, c.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(leftover); !errors.Is(err, os.ErrNotExist) {
		t.Error("leftover temp file should be removed on open")
	}
	if _, err := reopened.Create(sample(c)); !errors.Is(err, ErrFull) {
		t.Errorf("existing secrets should count toward the limit, got %v", err)
	}
	if _, err := reopened.Claim(id, linkToken, accessToken); err != nil {
		t.Errorf("secret should survive a restart: %v", err)
	}
}
