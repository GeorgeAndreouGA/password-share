// Package store keeps encrypted secrets on disk, one file per secret, and
// guarantees that each one is handed out at most once.
//
// The store never sees plaintext or decryption keys. It holds ciphertext and
// the SHA-256 hashes of two tokens that the browser derives from the key in the
// link fragment (and, optionally, a passphrase).
package store

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// MaxAttempts is how many wrong passphrases destroy a secret.
const MaxAttempts = 5

var (
	// ErrNotFound covers unknown, expired, already opened and destroyed
	// secrets, and a wrong link token. Callers must not tell these apart.
	ErrNotFound = errors.New("secret not found")
	// ErrFull means the store already holds its maximum number of secrets.
	ErrFull = errors.New("secret store is full")
)

// WrongPassphraseError reports a failed passphrase attempt. Left is the number
// of attempts remaining; zero means the secret has just been destroyed.
type WrongPassphraseError struct{ Left int }

func (e *WrongPassphraseError) Error() string {
	return fmt.Sprintf("wrong passphrase, %d attempts left", e.Left)
}

// Secret is what gets persisted.
type Secret struct {
	Ciphertext []byte    `json:"ciphertext"`
	IV         []byte    `json:"iv"`
	Salt       []byte    `json:"salt"`
	LinkHash   []byte    `json:"linkHash"`
	AccessHash []byte    `json:"accessHash"`
	Passphrase bool      `json:"passphrase"`
	ExpiresAt  time.Time `json:"expiresAt"`
	Attempts   int       `json:"attempts"`
}

var idPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)

const (
	suffix    = ".secret"
	tmpPrefix = ".tmp-"
)

// Store is safe for concurrent use. It assumes a single process owns the
// directory; even if two did, a secret could still only be claimed once
// because claiming requires winning the file removal.
type Store struct {
	mu    sync.Mutex
	dir   string
	max   int
	count int
	now   func() time.Time
}

// Open prepares dir (mode 0700) and removes leftovers from interrupted writes.
func Open(dir string, max int, now func() time.Time) (*Store, error) {
	if now == nil {
		now = time.Now
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	s := &Store{dir: dir, max: max, now: now}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read data dir: %w", err)
	}
	for _, e := range entries {
		switch {
		case strings.HasPrefix(e.Name(), tmpPrefix):
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				return nil, fmt.Errorf("remove leftover file: %w", err)
			}
		case strings.HasSuffix(e.Name(), suffix):
			s.count++
		}
	}
	return s, nil
}

// Create persists sec and returns its identifier.
func (s *Store) Create(sec Secret) (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	id := base64.RawURLEncoding.EncodeToString(raw)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.count >= s.max {
		return "", ErrFull
	}
	sec.Attempts = MaxAttempts
	if err := s.write(id, sec); err != nil {
		return "", err
	}
	s.count++
	return id, nil
}

// Peek returns a secret's public details without consuming it.
func (s *Store) Peek(id string, linkToken []byte) (Secret, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authorize(id, linkToken)
}

// Claim returns the secret and deletes it. Only one caller can ever succeed.
func (s *Store) Claim(id string, linkToken, accessToken []byte) (Secret, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sec, err := s.authorize(id, linkToken)
	if err != nil {
		return Secret{}, err
	}
	if !matches(sec.AccessHash, accessToken) {
		sec.Attempts--
		if sec.Attempts <= 0 {
			if err := s.remove(id); err != nil && !errors.Is(err, ErrNotFound) {
				return Secret{}, err
			}
			return Secret{}, &WrongPassphraseError{Left: 0}
		}
		if err := s.write(id, sec); err != nil {
			// Fail closed: if the attempt cannot be counted, the secret
			// must not stay open to unlimited guessing.
			return Secret{}, errors.Join(err, s.remove(id))
		}
		return Secret{}, &WrongPassphraseError{Left: sec.Attempts}
	}
	// Delete before returning. If the removal fails nothing is disclosed.
	if err := s.remove(id); err != nil {
		return Secret{}, err
	}
	return sec, nil
}

// Destroy deletes a secret on behalf of someone who holds its link.
func (s *Store) Destroy(id string, linkToken []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.authorize(id, linkToken); err != nil {
		return err
	}
	return s.remove(id)
}

// Sweep deletes expired and unreadable secrets and reports how many.
func (s *Store) Sweep() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return 0, err
	}
	removed, live := 0, 0
	var errs []error
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), suffix)
		if !ok {
			continue
		}
		sec, err := s.read(id)
		if err == nil && s.now().Before(sec.ExpiresAt) {
			live++
			continue
		}
		if err := os.Remove(s.path(id)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
			live++
			continue
		}
		removed++
	}
	s.count = live
	return removed, errors.Join(errs...)
}

// Ready checks that the data directory still accepts writes.
func (s *Store) Ready() error {
	f, err := os.CreateTemp(s.dir, tmpPrefix+"probe-*")
	if err != nil {
		return err
	}
	return errors.Join(f.Close(), os.Remove(f.Name()))
}

// authorize loads a live secret and checks the link token. Callers hold s.mu.
func (s *Store) authorize(id string, linkToken []byte) (Secret, error) {
	if !idPattern.MatchString(id) {
		return Secret{}, ErrNotFound
	}
	sec, err := s.read(id)
	if err != nil {
		return Secret{}, err
	}
	if !s.now().Before(sec.ExpiresAt) {
		if err := s.remove(id); err != nil && !errors.Is(err, ErrNotFound) {
			return Secret{}, err
		}
		return Secret{}, ErrNotFound
	}
	if !matches(sec.LinkHash, linkToken) {
		return Secret{}, ErrNotFound
	}
	return sec, nil
}

func (s *Store) path(id string) string { return filepath.Join(s.dir, id+suffix) }

func (s *Store) read(id string) (Secret, error) {
	b, err := os.ReadFile(s.path(id))
	if errors.Is(err, fs.ErrNotExist) {
		return Secret{}, ErrNotFound
	}
	if err != nil {
		return Secret{}, err
	}
	var sec Secret
	if err := json.Unmarshal(b, &sec); err != nil {
		return Secret{}, fmt.Errorf("corrupt secret file: %w", err)
	}
	return sec, nil
}

// write replaces the file atomically so readers never see a partial record.
func (s *Store) write(id string, sec Secret) error {
	b, err := json.Marshal(sec)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(s.dir, tmpPrefix+"*") // created with mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // no-op once renamed
	_, werr := f.Write(b)
	if err := errors.Join(werr, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), s.path(id))
}

func (s *Store) remove(id string) error {
	err := os.Remove(s.path(id))
	if errors.Is(err, fs.ErrNotExist) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	s.count--
	// Make the removal durable so a crash cannot bring the secret back.
	d, err := os.Open(s.dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

func matches(hash, token []byte) bool {
	sum := sha256.Sum256(token)
	return subtle.ConstantTimeCompare(hash, sum[:]) == 1
}
