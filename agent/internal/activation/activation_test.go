package activation

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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

// R6.3 L1 finding: an initialized store that holds no grant must be REPORTED as an empty list ([]), not as JSON null, because the manager reads
// only a list as "the agent confirms it holds no grant". Missing, unreadable, corrupt or uninitialized state must stay unconfirmed (null).
func jsonOf(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestAnEmptyButValidStoreSerializesAsAnEmptyList(t *testing.T) {
	s := newStore(t)
	if err := s.Initialize(); err != nil {
		t.Fatal(err)
	}
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	if got := jsonOf(t, s.Snapshot()); got != "[]" {
		t.Fatalf("the snapshot of an empty store serialized as %s, want []", got)
	}
	g, ok := s.Confirmed()
	if !ok || jsonOf(t, g) != "[]" {
		t.Fatalf("an initialized valid empty store must be confirmed as []: %v %s", ok, jsonOf(t, g))
	}
}

func TestEveryNonValidStateStaysUnconfirmed(t *testing.T) {
	missing := newStore(t)
	_ = missing.Load() // a missing file loads as an empty set, which is not a confirmation
	if _, ok := missing.Confirmed(); ok {
		t.Fatal("a missing store was confirmed")
	}
	corrupt := newStore(t)
	os.WriteFile(corrupt.Path, []byte("{not json"), 0o600)
	_ = corrupt.Load()
	if _, ok := corrupt.Confirmed(); ok {
		t.Fatal("a corrupt store was confirmed")
	}
	loose := newStore(t) // a file that anyone can write is untrusted
	os.WriteFile(loose.Path, []byte("[]\n"), 0o666)
	os.Chmod(loose.Path, 0o666)
	_ = loose.Load()
	if _, ok := loose.Confirmed(); ok {
		t.Fatal("an untrusted (world-writable) store was confirmed")
	}
	unloaded := newStore(t) // initialized on disk but never loaded by this process
	if err := unloaded.Initialize(); err != nil {
		t.Fatal(err)
	}
	if _, ok := unloaded.Confirmed(); ok {
		t.Fatal("a store this process never loaded was confirmed")
	}
	var nilStore *Store
	if _, ok := nilStore.Confirmed(); ok {
		t.Fatal("no store at all was confirmed")
	}
	Install(nil)
	if Reported() != nil {
		t.Fatal("with no installed store the report must be null (unconfirmed)")
	}
}

func TestAStoreThatBecomesUnreadableAfterLoadingIsNoLongerConfirmed(t *testing.T) {
	s := newStore(t)
	if err := s.Initialize(); err != nil || s.Load() != nil {
		t.Fatal("setup")
	}
	if _, ok := s.Confirmed(); !ok {
		t.Fatal("setup: not confirmed")
	}
	os.Remove(s.Path)
	if _, ok := s.Confirmed(); ok {
		t.Fatal("a store whose file vanished stayed confirmed")
	}
	os.WriteFile(s.Path, []byte("garbage"), 0o600)
	if _, ok := s.Confirmed(); ok {
		t.Fatal("a store whose file became corrupt stayed confirmed")
	}
}

func TestInitializeNeverOverwritesAnExistingStoreAndReportedCarriesLiveGrants(t *testing.T) {
	s := newStore(t)
	if err := s.Replace([]Grant{grant("dot", "test", time.Hour)}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(s.Path)
	if err := s.Initialize(); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(s.Path)
	if string(before) != string(after) {
		t.Fatal("Initialize overwrote an existing store")
	}
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	Install(s)
	t.Cleanup(func() { Install(nil) })
	if got := Reported(); len(got) != 1 || got[0].Kind != "dot" {
		t.Fatalf("a live grant must be reported: %v", got)
	}
}

// R6.3 L1: Confirmed never reports a set that differs from the persisted one. An explicit empty list is persisted as [], never null; a persisted null is unconfirmed.
func TestReplacingWithAnExplicitEmptyListPersistsAnEmptyListNotNull(t *testing.T) {
	s := newStore(t)
	for _, in := range [][]Grant{nil, {}, append([]Grant(nil), []Grant{}...)} {
		if err := s.Replace(in); err != nil {
			t.Fatal(err)
		}
		raw, _ := os.ReadFile(s.Path)
		if strings.TrimSpace(string(raw)) != "[]" {
			t.Fatalf("an empty replacement persisted %q, want []", raw)
		}
		if g, ok := s.Confirmed(); !ok || jsonOf(t, g) != "[]" {
			t.Fatalf("an empty replacement must be confirmed as []: %v %s", ok, jsonOf(t, g))
		}
	}
}

func TestAPersistedNullIsNeverConfirmedAsEmpty(t *testing.T) {
	s := newStore(t)
	os.WriteFile(s.Path, []byte("null\n"), 0o600)
	_ = s.Load()
	if _, ok := s.Confirmed(); ok {
		t.Fatal("a persisted null was confirmed")
	}
}

func TestConfirmedRefusesAnInMemorySetThatDiffersFromThePersistedOne(t *testing.T) {
	s := newStore(t)
	if err := s.Initialize(); err != nil || s.Load() != nil {
		t.Fatal("setup")
	}
	// the valid persisted set gains a grant behind the process's back: memory (empty) != file (one grant)
	other := newStore(t)
	other.Path = s.Path
	if err := other.Replace([]Grant{grant("dot", "test", time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if g, ok := s.Confirmed(); ok {
		t.Fatalf("an empty in-memory snapshot was confirmed while the valid persisted set differs: %v", g)
	}
	// and the other way round: memory holds a grant, the valid persisted file is empty
	s2 := newStore(t)
	if err := s2.Replace([]Grant{grant("dot", "test", time.Hour)}); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(s2.Path, []byte("[]\n"), 0o600)
	if g, ok := s2.Confirmed(); ok {
		t.Fatalf("an in-memory grant was confirmed while the valid persisted set is empty: %v", g)
	}
	// a changed field of the same grant is also an inconsistency
	s3 := newStore(t)
	if err := s3.Replace([]Grant{grant("dot", "test", time.Hour)}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(s3.Path)
	os.WriteFile(s3.Path, []byte(strings.Replace(string(raw), `"id": "`, `"id": "x`, 1)), 0o600)
	if _, ok := s3.Confirmed(); ok {
		t.Fatal("a grant whose persisted authorization id differs was confirmed")
	}
	// consistent state stays confirmed
	s4 := newStore(t)
	if err := s4.Replace([]Grant{grant("dot", "test", time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if g, ok := s4.Confirmed(); !ok || len(g) != 1 {
		t.Fatalf("a consistent store must be confirmed: %v %v", ok, g)
	}
}
