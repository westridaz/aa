package certstore

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func policy(ca *testCA) Policy { return Policy{Name: testName, Roots: ca.pool} }

func TestValidateAcceptsAGoodCertificate(t *testing.T) {
	ca := newCA(t)
	for _, kt := range []string{"ecdsa", "rsa2048"} {
		c, k := ca.issue(t, leafOpts{keyType: kt})
		pair, info, reason, err := Validate(c, k, policy(ca))
		if err != nil || reason != "" || pair == nil {
			t.Fatalf("%s: %v %s", kt, err, reason)
		}
		if info.Fingerprint == "" || len(info.Names) != 1 || info.KeyType == "" {
			t.Fatalf("%+v", info)
		}
	}
}

func TestValidateRefusesEachBadCertificateWithItsOwnReason(t *testing.T) {
	ca := newCA(t)
	other := newCA(t)
	good, goodKey := ca.issue(t, leafOpts{})
	_, otherKey := ca.issue(t, leafOpts{})
	now := time.Now()
	encKey := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00"}, Bytes: []byte("x")})
	type tc struct {
		name      string
		cert, key []byte
		pol       Policy
		want      string
	}
	mk := func(o leafOpts) ([]byte, []byte) { return ca.issue(t, o) }
	expC, expK := mk(leafOpts{notBefore: now.Add(-48 * time.Hour), notAfter: now.Add(-time.Hour)})
	futC, futK := mk(leafOpts{notBefore: now.Add(time.Hour), notAfter: now.Add(48 * time.Hour)})
	soonC, soonK := mk(leafOpts{notAfter: now.Add(10 * time.Minute)})
	wrongC, wrongK := mk(leafOpts{names: []string{"other.example.test"}})
	wildC, wildK := mk(leafOpts{names: []string{"*.example.test"}})
	foreignC, foreignK := other.issue(t, leafOpts{})
	weakC, weakK := mk(leafOpts{keyType: "rsa1024"})
	edC, edK := mk(leafOpts{keyType: "ed25519"})
	cliC, cliK := mk(leafOpts{noServer: true})
	for _, c := range []tc{
		{"key mismatch", good, otherKey, policy(ca), ReasonKeyMismatch},
		{"swapped files", goodKey, good, policy(ca), ReasonNotPEM},
		{"not pem", []byte("hello"), goodKey, policy(ca), ReasonNotPEM},
		{"empty key", good, nil, policy(ca), ReasonNotPEM},
		{"encrypted key", good, encKey, policy(ca), ReasonEncryptedKey},
		{"expired", expC, expK, policy(ca), ReasonExpired},
		{"not yet valid", futC, futK, policy(ca), ReasonNotYetValid},
		{"expires within the hour", soonC, soonK, policy(ca), ReasonExpiringSoon},
		{"wrong name", wrongC, wrongK, policy(ca), ReasonNameMismatch},
		{"wildcard of a sibling", wildC, wildK, Policy{Name: "a.b.example.test", Roots: ca.pool}, ReasonNameMismatch},
		{"no name configured", good, goodKey, Policy{Roots: ca.pool}, ReasonNameMismatch},
		{"untrusted chain", foreignC, foreignK, policy(ca), ReasonUntrustedChain},
		{"weak rsa", weakC, weakK, policy(ca), ReasonWeakKey},
		{"ed25519", edC, edK, policy(ca), ReasonWeakKey},
		{"client-auth only", cliC, cliK, policy(ca), ReasonUntrustedChain},
		{"oversized", append(good, make([]byte, MaxCertBytes)...), goodKey, policy(ca), ReasonTooLarge},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := c.pol
			p.Now = now
			pair, _, reason, err := Validate(c.cert, c.key, p)
			if err == nil || pair != nil || reason != c.want {
				t.Fatalf("reason=%q err=%v, want %q", reason, err, c.want)
			}
			if strings.Contains(err.Error(), "PRIVATE") || strings.Contains(err.Error(), "BEGIN") || strings.Contains(err.Error(), "/tmp") {
				t.Fatalf("the error leaks detail: %v", err)
			}
		})
	}
	// A wildcard covering the name is fine.
	if _, _, r, err := Validate(wildC, wildK, Policy{Name: "dns.example.test", Roots: ca.pool, Now: now}); err != nil {
		t.Fatalf("wildcard: %s %v", r, err)
	}
	// The system trust store is the default: a private CA is not in it.
	if _, _, r, _ := Validate(good, goodKey, Policy{Name: testName, Now: now}); r != ReasonUntrustedChain {
		t.Fatalf("a private CA was trusted without being configured: %q", r)
	}
	_ = x509.NewCertPool
}

func newStore(t *testing.T) *Store {
	t.Helper()
	return &Store{Dir: filepath.Join(t.TempDir(), "certs")}
}

func promote(t *testing.T, s *Store, ca *testCA, o leafOpts) *Gen {
	t.Helper()
	c, k := ca.issue(t, o)
	_, info, _, err := Validate(c, k, policy(ca))
	if err != nil {
		t.Fatal(err)
	}
	g, err := s.Promote(c, k, info)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestStoreIsRootOnlyAtomicAndKeepsPreviousGenerations(t *testing.T) {
	ca := newCA(t)
	s := newStore(t)
	s.Keep = 3
	var names []string
	for i := 0; i < 5; i++ {
		g := promote(t, s, ca, leafOpts{})
		names = append(names, g.Name)
		time.Sleep(2 * time.Millisecond)
	}
	live, err := s.Live()
	if err != nil || live.Name != names[4] {
		t.Fatalf("live = %v %v", live, err)
	}
	if gs := s.Generations(); len(gs) != 3 || gs[2].Name != names[4] || gs[0].Name != names[2] {
		t.Fatalf("pruning kept %d generations", len(gs))
	}
	fi, _ := os.Stat(s.Dir)
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("store mode %v", fi.Mode().Perm())
	}
	for _, f := range []string{live.CertPath(), live.KeyPath(), filepath.Join(live.Dir, metaFile)} {
		if fi, err := os.Stat(f); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", f, fi, err)
		}
	}
	// The stable consumer paths resolve to the live generation.
	b1, _ := os.ReadFile(s.LiveCertPath())
	b2, _ := os.ReadFile(live.CertPath())
	if string(b1) != string(b2) {
		t.Fatal("the stable path does not resolve to the live generation")
	}
	ents, _ := os.ReadDir(s.Dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Fatalf("temporary work left behind: %s", e.Name())
		}
	}
}

func TestStoreOpenTightensALooseDirectoryAndRemovesInterruptedWork(t *testing.T) {
	s := newStore(t)
	_ = os.MkdirAll(filepath.Join(s.Dir, ".tmp-gen-crash"), 0o755)
	_ = os.Chmod(s.Dir, 0o755)
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(s.Dir); fi.Mode().Perm() != 0o700 {
		t.Fatal("a loose store directory was not tightened")
	}
	if _, err := os.Stat(filepath.Join(s.Dir, ".tmp-gen-crash")); err == nil {
		t.Fatal("interrupted work was kept")
	}
	if err := (&Store{Dir: "relative"}).Open(); err == nil {
		t.Fatal("a relative store directory was accepted")
	}
}

func TestACorruptLiveGenerationFallsBackToTheNewestIntactOne(t *testing.T) {
	ca := newCA(t)
	s := newStore(t)
	first := promote(t, s, ca, leafOpts{})
	time.Sleep(2 * time.Millisecond)
	second := promote(t, s, ca, leafOpts{})
	if err := os.WriteFile(second.KeyPath(), []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Live(); err == nil {
		t.Fatal("a corrupt live generation was reported intact")
	}
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	live, err := s.Live()
	if err != nil || live.Name != first.Name {
		t.Fatalf("recovered to %v %v, want %s", live, err, first.Name)
	}
	// A dangling or hostile link is not followed.
	_ = os.Remove(filepath.Join(s.Dir, "live"))
	_ = os.Symlink("../../etc", filepath.Join(s.Dir, "live"))
	if _, err := s.Live(); err == nil {
		t.Fatal("a link that does not name a generation was accepted")
	}
}

func writeSource(t *testing.T, dir string, cert, key []byte, keyMode os.FileMode) Source {
	t.Helper()
	s := Source{CertPath: filepath.Join(dir, "fullchain.pem"), KeyPath: filepath.Join(dir, "privkey.pem")}
	if err := os.WriteFile(s.CertPath, cert, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.KeyPath, key, keyMode); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(s.KeyPath, keyMode)
	return s
}

type rig struct {
	t   *testing.T
	ca  *testCA
	src Source
	y   *Syncer
	now time.Time
}

func newRig(t *testing.T) *rig {
	t.Helper()
	ca := newCA(t)
	dir := t.TempDir()
	c, k := ca.issue(t, leafOpts{})
	r := &rig{t: t, ca: ca, now: time.Now()}
	r.src = writeSource(t, dir, c, k, 0o600)
	r.y = &Syncer{Source: r.src, Store: &Store{Dir: filepath.Join(t.TempDir(), "certs")}, Name: testName, Roots: ca.pool, Now: func() time.Time { return r.now }}
	return r
}

func (r *rig) deploy(o leafOpts) {
	c, k := r.ca.issue(r.t, o)
	r.write(c, k)
}

func (r *rig) write(c, k []byte) {
	r.t.Helper()
	if err := os.WriteFile(r.src.CertPath, c, 0o644); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(r.src.KeyPath, k, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) live() string {
	g, err := r.y.Store.Live()
	if err != nil {
		return ""
	}
	return g.Info.Fingerprint
}

func TestSyncPromotesTheFirstCertificateAndThenIsQuiet(t *testing.T) {
	r := newRig(t)
	res := r.y.Sync()
	if res.Outcome != Promoted || !res.Fresh || res.Gen == nil {
		t.Fatalf("%+v", res)
	}
	first := r.live()
	if res := r.y.Sync(); res.Outcome != Unchanged || res.Fresh {
		t.Fatalf("%+v", res)
	}
	if r.live() != first || len(r.y.Store.Generations()) != 1 {
		t.Fatal("an unchanged source created a generation")
	}
	if rep := r.y.Report(); rep.State != StateOK || rep.Fingerprint != first || rep.Failure != nil || rep.Generations != 1 {
		t.Fatalf("%+v", rep)
	}
}

func TestRenewalIsPromotedAndABadRenewalNeverReplacesAWorkingCertificate(t *testing.T) {
	r := newRig(t)
	r.y.Sync()
	good := r.live()
	now := r.now
	bad := map[string]func(){
		"key_mismatch":  func() { c, _ := r.ca.issue(t, leafOpts{}); _, k := r.ca.issue(t, leafOpts{}); r.write(c, k) },
		"name_mismatch": func() { r.deploy(leafOpts{names: []string{"other.example.test"}}) },
		"expired":       func() { r.deploy(leafOpts{notBefore: now.Add(-72 * time.Hour), notAfter: now.Add(-time.Hour)}) },
		"untrusted_chain": func() {
			o := newCA(t)
			c, k := o.issue(t, leafOpts{})
			r.write(c, k)
		},
		"weak_key": func() { r.deploy(leafOpts{keyType: "rsa1024"}) },
		"not_pem":  func() { r.write([]byte("garbage"), []byte("garbage")) },
		"older_than_live": func() {
			r.deploy(leafOpts{notBefore: now.Add(-24 * time.Hour), notAfter: now.Add(90 * 24 * time.Hour)})
		},
	}
	for reason, mutate := range bad {
		mutate()
		res := r.y.Sync()
		if res.Outcome != Rejected || res.Reason != reason {
			t.Fatalf("%s: %+v", reason, res)
		}
		if r.live() != good {
			t.Fatalf("%s replaced the working certificate", reason)
		}
		if rep := r.y.Report(); rep.Failure == nil || rep.Failure.Reason != reason || rep.Fingerprint != good {
			t.Fatalf("%s: report %+v", reason, rep)
		}
	}
	// Recovery: a good renewal arrives, is promoted, and the failure is cleared.
	r.now = now.Add(time.Minute)
	r.deploy(leafOpts{notBefore: now, notAfter: now.Add(90 * 24 * time.Hour)})
	res := r.y.Sync()
	if res.Outcome != Promoted {
		t.Fatalf("%+v", res)
	}
	if r.live() == good {
		t.Fatal("the renewal was not promoted")
	}
	if rep := r.y.Report(); rep.Failure != nil || rep.Generations != 2 {
		t.Fatalf("%+v", rep)
	}
}

func TestARepeatedFailureIsCountedNotReportedAsNews(t *testing.T) {
	r := newRig(t)
	r.y.Sync()
	r.deploy(leafOpts{names: []string{"other.example.test"}})
	first := r.y.Sync()
	second := r.y.Sync()
	third := r.y.Sync()
	if !first.Fresh || second.Fresh || third.Fresh {
		t.Fatalf("fresh flags %v %v %v", first.Fresh, second.Fresh, third.Fresh)
	}
	if rep := r.y.Report(); rep.Failure.Count != 3 {
		t.Fatalf("count %d", rep.Failure.Count)
	}
	// A different bad candidate is news again.
	r.deploy(leafOpts{keyType: "rsa1024"})
	if res := r.y.Sync(); !res.Fresh {
		t.Fatal("a new failure was suppressed")
	}
}

func TestAHalfDeliveredRenewalIsRefusedThenAcceptedWhenTheKeyLands(t *testing.T) {
	r := newRig(t)
	r.y.Sync()
	good := r.live()
	newC, newK := r.ca.issue(t, leafOpts{notBefore: r.now, notAfter: r.now.Add(90 * 24 * time.Hour)})
	oldK, _ := os.ReadFile(r.src.KeyPath)
	r.write(newC, oldK) // the receiver wrote the certificate first
	if res := r.y.Sync(); res.Outcome != Rejected || res.Reason != ReasonKeyMismatch || r.live() != good {
		t.Fatalf("%+v", res)
	}
	r.write(newC, newK) // the key arrives
	if res := r.y.Sync(); res.Outcome != Promoted {
		t.Fatalf("%+v", res)
	}
}

func TestTheLastKnownGoodSurvivesARestartAndABadSource(t *testing.T) {
	r := newRig(t)
	r.y.Sync()
	good := r.live()
	r.deploy(leafOpts{names: []string{"other.example.test"}})
	r.y.Sync()
	// A fresh Syncer on the same store, as after an agent restart: the good certificate and
	// the failure record are both still there.
	y2 := &Syncer{Source: r.src, Store: &Store{Dir: r.y.Store.Dir}, Name: testName, Roots: r.ca.pool, Now: func() time.Time { return r.now }}
	if rep := y2.Report(); rep.Fingerprint != good || rep.Failure == nil || rep.Failure.Reason != ReasonNameMismatch {
		t.Fatalf("%+v", rep)
	}
	// Even with the source files gone the live certificate is kept.
	_ = os.Remove(r.src.CertPath)
	if res := y2.Sync(); res.Outcome != Rejected || res.Reason != ReasonNoSource || res.Gen == nil || res.Gen.Info.Fingerprint != good {
		t.Fatalf("%+v", res)
	}
}

func TestSourcePermissionsAreChecked(t *testing.T) {
	// Run each case on its own rig (the closures above close over the outer one).
	cases := map[string]struct {
		mod  func(*rig)
		want string
	}{
		"group-readable key": {func(r *rig) { _ = os.Chmod(r.src.KeyPath, 0o640) }, ReasonSourcePerms},
		"world-readable key": {func(r *rig) { _ = os.Chmod(r.src.KeyPath, 0o644) }, ReasonSourcePerms},
		"writable cert":      {func(r *rig) { _ = os.Chmod(r.src.CertPath, 0o666) }, ReasonSourcePerms},
		"key is a directory": {func(r *rig) { _ = os.Remove(r.src.KeyPath); _ = os.Mkdir(r.src.KeyPath, 0o700) }, ReasonSourcePerms},
		"empty key":          {func(r *rig) { _ = os.Truncate(r.src.KeyPath, 0) }, ReasonTooLarge},
		"missing":            {func(r *rig) { _ = os.Remove(r.src.KeyPath) }, ReasonNoSource},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			c.mod(r)
			if res := r.y.Sync(); res.Outcome != Rejected || res.Reason != c.want {
				t.Fatalf("%+v", res)
			}
			if r.live() != "" {
				t.Fatal("a refused source was promoted")
			}
		})
	}
	// The source is never repaired.
	rr := newRig(t)
	_ = os.Chmod(rr.src.KeyPath, 0o640)
	rr.y.Sync()
	if fi, _ := os.Stat(rr.src.KeyPath); fi.Mode().Perm() != 0o640 {
		t.Fatal("the agent changed the receiver's file mode")
	}
}

func TestExpiryMonitoring(t *testing.T) {
	r := newRig(t)
	r.deploy(leafOpts{notBefore: r.now.Add(-time.Hour), notAfter: r.now.Add(30 * 24 * time.Hour)})
	r.y.Sync()
	for _, tc := range []struct {
		advance time.Duration
		state   string
		days    int
	}{
		{0, StateOK, 29},
		{16 * 24 * time.Hour, StateWarning, 13},
		{26 * 24 * time.Hour, StateCritical, 3},
		{29*24*time.Hour + 30*time.Minute, StateCritical, 0},
		{31 * 24 * time.Hour, StateExpired, 0},
	} {
		r.now = time.Now().Add(tc.advance)
		if rep := r.y.Report(); rep.State != tc.state || rep.DaysLeft != tc.days {
			t.Fatalf("+%v: %+v, want %s/%d", tc.advance, rep, tc.state, tc.days)
		}
	}
	// Thresholds are the operator's.
	r.y.WarnDays, r.y.CritDays = 40, 35
	r.now = time.Now()
	if rep := r.y.Report(); rep.State != StateCritical {
		t.Fatalf("%+v", rep)
	}
	// An expired live certificate is reported, never replaced by itself or hidden.
	if (&Syncer{Store: &Store{Dir: t.TempDir()}}).Report().State != StateNone {
		t.Fatal("an empty store must report none")
	}
}

func TestReportAndStateHoldNoSecrets(t *testing.T) {
	r := newRig(t)
	r.y.Sync()
	r.deploy(leafOpts{names: []string{"other.example.test"}})
	r.y.Sync()
	raw, _ := os.ReadFile(filepath.Join(r.y.Store.Dir, "state.json"))
	_, k := r.ca.issue(t, leafOpts{})
	for _, s := range []string{"PRIVATE", "BEGIN", string(k[:20]), r.src.KeyPath, r.src.CertPath} {
		if strings.Contains(string(raw), s) {
			t.Fatalf("state.json contains %q", s)
		}
	}
	if fi, _ := os.Stat(filepath.Join(r.y.Store.Dir, "state.json")); fi.Mode().Perm() != 0o600 {
		t.Fatal("state.json mode")
	}
}
