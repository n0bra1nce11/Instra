package auth

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func manager() (*Manager, *time.Time) {
	now := time.Unix(1_800_000_000, 0)
	m := New(time.Hour)
	m.now = func() time.Time { return now }
	return m, &now
}

func TestTokenSingleUseUnderConcurrency(t *testing.T) {
	m, _ := manager()
	tok := m.Issue()
	if len(tok) < 43 {
		t.Fatalf("token has less than 256 bits: %q", tok)
	}
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if _, err := m.Exchange(tok, ""); err == nil {
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatalf("%d exchanges succeeded", ok.Load())
	}
}

func TestTokenExpiryAndReplacement(t *testing.T) {
	m, now := manager()
	tok := m.Issue()
	*now = now.Add(TokenLife + time.Second)
	if _, err := m.Exchange(tok, ""); !errors.Is(err, ErrToken) {
		t.Error("expired token accepted")
	}
	old := m.Issue()
	fresh := m.Issue()
	if _, err := m.Exchange(old, ""); err == nil {
		t.Error("a replaced token still works")
	}
	if _, err := m.Exchange(fresh, ""); err != nil {
		t.Error(err)
	}
	if _, err := New(time.Hour).Exchange("", ""); err == nil {
		t.Error("empty token accepted before any was issued")
	}
}

func TestBothSecretsNeeded(t *testing.T) {
	m, _ := manager()
	s, err := m.Exchange(m.Issue(), "")
	if err != nil {
		t.Fatal(err)
	}
	if !m.Check(s.Cookie, s.Key) {
		t.Fatal("valid session refused")
	}
	for name, p := range map[string][2]string{"cookie only": {s.Cookie, ""}, "key only": {"", s.Key}, "swapped": {s.Key, s.Cookie}, "wrong key": {s.Cookie, s.Key + "x"}, "none": {"", ""}} {
		if m.Check(p[0], p[1]) {
			t.Errorf("%s accepted", name)
		}
	}
	o, _ := m.Exchange(m.Issue(), "")
	if m.Check(s.Cookie, o.Key) {
		t.Error("keys of different sessions can be mixed")
	}
}

func TestIdleExpiryAndRevocation(t *testing.T) {
	m, now := manager()
	s, _ := m.Exchange(m.Issue(), "")
	for range 3 {
		*now = now.Add(50 * time.Minute)
		if !m.Check(s.Cookie, s.Key) {
			t.Fatal("an active session expired")
		}
	}
	*now = now.Add(61 * time.Minute)
	if m.Check(s.Cookie, s.Key) {
		t.Error("idle session still valid")
	}
	s, _ = m.Exchange(m.Issue(), "")
	m.Revoke(s.Cookie)
	if m.Check(s.Cookie, s.Key) {
		t.Error("revoked session still valid")
	}
}

func TestExchangeRateLimit(t *testing.T) {
	m, now := manager()
	tok := m.Issue()
	limited := false
	for range 50 {
		_, err := m.Exchange("guess", "")
		limited = limited || errors.Is(err, ErrLimited)
	}
	if !limited {
		t.Error("guessing is not limited")
	}
	*now = now.Add(10 * time.Second)
	if _, err := m.Exchange(tok, ""); err != nil {
		t.Errorf("someone else's guessing locked the user out: %v", err)
	}
}

func TestSecondTabKeepsTheFirstSignedIn(t *testing.T) {
	m := New(time.Hour)
	a, _ := m.Exchange(m.Issue(), "")
	b, err := m.Exchange(m.Issue(), a.Cookie)
	if err != nil || b.Cookie != a.Cookie || b.Key == a.Key {
		t.Fatalf("%v", err)
	}
	if !m.Check(a.Cookie, a.Key) || !m.Check(b.Cookie, b.Key) {
		t.Error("a tab was signed out")
	}
	if c, _ := m.Exchange(m.Issue(), "planted"); c.Cookie == "planted" {
		t.Error("an unknown cookie became a session")
	}
	for range maxKeys {
		_, _ = m.Exchange(m.Issue(), a.Cookie)
	}
	if m.Check(a.Cookie, a.Key) {
		t.Error("the number of keys is not limited")
	}
	m.Revoke(a.Cookie)
	if m.Check(b.Cookie, b.Key) {
		t.Error("signing out must end every tab")
	}
}

func TestSecondTabAtTheSessionLimit(t *testing.T) {
	m := New(time.Hour)
	now := time.Now()
	m.now = func() time.Time { now = now.Add(time.Second); return now }
	mine, _ := m.Exchange(m.Issue(), "")
	for range maxSessions - 1 {
		_, _ = m.Exchange(m.Issue(), "")
	}
	if s, _ := m.Exchange(m.Issue(), mine.Cookie); s.Cookie != mine.Cookie || !m.Check(mine.Cookie, mine.Key) {
		t.Error("extending the oldest session removed it")
	}
}
