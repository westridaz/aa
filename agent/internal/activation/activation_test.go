package activation

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

func newStore(t *testing.T) *Store {
	return &Store{Path: filepath.Join(t.TempDir(), "activation.json"), Now: func() time.Time { return t0 }}
}

func grant(kind, scope string, d time.Duration) Grant {
	return Grant{Kind: kind, Scope: scope, ID: "auth-1", Expires: t0.Add(d)}
}

func TestEverythingIsOffByDefault(t *testing.T) {
	s := newStore(t)
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	for _, k := range Kinds {
		if s.Authorized(k) {
			t.Fatalf("%s authorized with no grant", k)
		}
	}
	Install(nil)
	if Any() || Authorized("dot") || len(Grants()) != 0 {
		t.Fatal("no installed store must mean every protocol off")
	}
}

func TestGrantsArePerProtocolAndIndependent(t *testing.T) {
	s := newStore(t)
	if err := s.Replace([]Grant{grant("doq", ScopeTest, time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if !s.Authorized("doq") || s.Authorized("dot") || s.Authorized("doh") {
		t.Fatal("a DoQ grant must authorize DoQ only")
	}
	Install(s)
	defer Install(nil)
	if !Authorized("doq") || Authorized("dot") || !Any() {
		t.Fatal("process-wide view disagrees")
	}
}

func TestValidation(t *testing.T) {
	s := newStore(t)
	bad := map[string]Grant{
		"unknown kind":     grant("dnscrypt", ScopeTest, time.Hour),
		"unknown scope":    grant("dot", "prod", time.Hour),
		"no id":            {Kind: "dot", Scope: ScopeTest, Expires: t0.Add(time.Hour)},
		"no expiry":        {Kind: "dot", Scope: ScopeTest, ID: "x"},
		"already expired":  grant("dot", ScopeTest, -time.Minute),
		"test too long":    grant("dot", ScopeTest, 31*24*time.Hour),
		"release too long": grant("dot", ScopeRelease, 366*24*time.Hour),
	}
	for name, g := range bad {
		if err := s.Replace([]Grant{g}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := s.Replace([]Grant{grant("dot", ScopeTest, time.Hour), grant("dot", ScopeTest, time.Hour)}); err == nil {
		t.Error("a duplicate grant was accepted")
	}
	if err := s.Replace([]Grant{grant("dot", ScopeRelease, 300*24*time.Hour)}); err != nil {
		t.Errorf("a release grant within a year must be accepted: %v", err)
	}
	if s.Authorized("doh") {
		t.Fatal("rejected sets must not authorize anything")
	}
}

func TestOneBadGrantRejectsTheWholeSetAndKeepsTheOldOne(t *testing.T) {
	s := newStore(t)
	if err := s.Replace([]Grant{grant("dot", ScopeTest, time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := s.Replace([]Grant{grant("doh", ScopeTest, time.Hour), grant("doq", "x", time.Hour)}); err == nil {
		t.Fatal("expected refusal")
	}
	if !s.Authorized("dot") || s.Authorized("doh") {
		t.Fatal("a refused set changed what is authorized")
	}
}

func TestAnExpiredGrantStopsAuthorizingWithoutAnyAction(t *testing.T) {
	now := t0
	s := &Store{Path: filepath.Join(t.TempDir(), "a.json"), Now: func() time.Time { return now }}
	if err := s.Replace([]Grant{grant("doq", ScopeTest, time.Hour)}); err != nil {
		t.Fatal(err)
	}
	now = t0.Add(2 * time.Hour)
	if s.Authorized("doq") || len(s.Snapshot()) != 0 {
		t.Fatal("an expired grant still authorizes")
	}
}

func TestPersistenceSurvivesARestartAndIsPrivate(t *testing.T) {
	s := newStore(t)
	if err := s.Replace([]Grant{grant("doh", ScopeTest, time.Hour)}); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(s.Path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", st, err)
	}
	s2 := &Store{Path: s.Path, Now: s.Now}
	if err := s2.Load(); err != nil || !s2.Authorized("doh") {
		t.Fatalf("not restored: %v", err)
	}
	// Revoking is replacing with nothing, and survives a restart too.
	if err := s.Replace(nil); err != nil {
		t.Fatal(err)
	}
	s3 := &Store{Path: s.Path, Now: s.Now}
	if err := s3.Load(); err != nil || s3.Authorized("doh") {
		t.Fatal("a revoked grant came back")
	}
}

func TestACorruptFileFailsClosed(t *testing.T) {
	s := newStore(t)
	os.WriteFile(s.Path, []byte("{not json"), 0o600)
	if err := s.Load(); err == nil {
		t.Fatal("a corrupt file must be reported")
	}
	if s.Authorized("dot") {
		t.Fatal("a corrupt file authorized something")
	}
}
