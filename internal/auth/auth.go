// Package auth manages launch tokens and sessions of the local workspace.
// Every secret lives only in memory, so a restart invalidates all of them.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"slices"
	"sync"
	"time"
)

// Errors returned by Exchange.
var (
	ErrToken   = errors.New("the sign-in link is invalid, expired or already used")
	ErrLimited = errors.New("too many failed sign-in attempts; wait a minute")
)

const (
	// TokenLife is how long a sign-in link works.
	TokenLife   = 5 * time.Minute
	maxFailures = 10 // per minute
	maxSessions = 8
	maxKeys     = 8 // tabs of one browser
)

// Session holds the two secrets of a signed-in browser. Both are needed for
// every request.
type Session struct{ Cookie, Key string }

type session struct {
	keys [][32]byte // one for each tab, oldest first
	used time.Time
}

// Manager issues and checks secrets.
type Manager struct {
	mu       sync.Mutex
	now      func() time.Time
	idle     time.Duration
	token    [32]byte
	expires  time.Time // zero when no token is outstanding
	sessions map[[32]byte]session
	failures int
	window   time.Time
}

// New returns a Manager whose sessions end after idle without a request.
func New(idle time.Duration) *Manager {
	return &Manager{now: time.Now, idle: idle, sessions: map[[32]byte]session{}}
}

func secret() string {
	b := make([]byte, 32)
	rand.Read(b) //nolint:errcheck // never fails; the runtime aborts instead
	return base64.RawURLEncoding.EncodeToString(b)
}

// Issue creates a single-use sign-in token and invalidates the previous one.
func (m *Manager) Issue() string {
	t := secret()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.token, m.expires = sha256.Sum256([]byte(t)), m.now().Add(TokenLife)
	return t
}

// Exchange turns a token into a session. A token works once. If cookie belongs
// to a live session, that session gets another key, so other tabs stay signed in.
func (m *Manager) Exchange(token, cookie string) (Session, error) {
	sum := sha256.Sum256([]byte(token))
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	if m.expires.IsZero() || !now.Before(m.expires) || subtle.ConstantTimeCompare(sum[:], m.token[:]) != 1 {
		// Only failures are limited, so guessing cannot lock the user out.
		if now.Sub(m.window) > time.Minute {
			m.window, m.failures = now, 0
		}
		if m.failures++; m.failures > maxFailures {
			return Session{}, ErrLimited
		}
		return Session{}, ErrToken
	}
	m.expires = time.Time{}
	s := Session{secret(), secret()}
	old, known := m.sessions[sha256.Sum256([]byte(cookie))]
	if known = known && now.Sub(old.used) <= m.idle; known {
		s.Cookie = cookie
	} else {
		old = session{}
		m.prune(now)
	}
	keys := append(slices.Clone(old.keys), sha256.Sum256([]byte(s.Key)))
	m.sessions[sha256.Sum256([]byte(s.Cookie))] = session{keys[max(0, len(keys)-maxKeys):], now}
	return s, nil
}

// prune drops expired sessions, and the oldest one if there are too many.
func (m *Manager) prune(now time.Time) {
	var oldest [32]byte
	var at time.Time
	for id, s := range m.sessions {
		if now.Sub(s.used) > m.idle {
			delete(m.sessions, id)
		} else if at.IsZero() || s.used.Before(at) {
			oldest, at = id, s.used
		}
	}
	if len(m.sessions) >= maxSessions {
		delete(m.sessions, oldest)
	}
}

// Check reports whether both secrets belong to one live session, and keeps
// that session alive.
func (m *Manager) Check(cookie, key string) bool {
	id, k := sha256.Sum256([]byte(cookie)), sha256.Sum256([]byte(key))
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	now := m.now()
	if ok && now.Sub(s.used) > m.idle {
		delete(m.sessions, id)
		return false
	}
	match := 0
	for _, x := range s.keys {
		match |= subtle.ConstantTimeCompare(k[:], x[:])
	}
	if match != 1 || !ok {
		return false
	}
	s.used = now
	m.sessions[id] = s
	return true
}

// Revoke ends a session.
func (m *Manager) Revoke(cookie string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, sha256.Sum256([]byte(cookie)))
}
