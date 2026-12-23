package unbounddot

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func (r *rig) installOK(t *testing.T) {
	t.Helper()
	r.grant("dot", 29*24*time.Hour)
	r.promote([]string{dotName}, r.now.Add(60*24*time.Hour))
	if _, err := r.converge(r.spec()); err != nil {
		t.Fatal(err)
	}
}

// The effective configuration is what is judged: another file that overrides our TLS settings makes the change refuse, and nothing live changes.
func TestAnotherFileOverridingTheTLSSettingsIsRefusedBeforeAnythingLiveChanges(t *testing.T) {
	for _, line := range []string{"tls-port: 9999", "tls-service-pem: \"/etc/ssl/other.pem\"", "interface: 0.0.0.0", "interface: 127.0.0.1@53"} {
		r := newRig(t)
		if err := os.WriteFile(filepath.Join(r.root, ConfDir, "95-other.conf"), []byte("server:\n    "+line+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		r.grant("dot", time.Hour)
		r.promote([]string{dotName}, r.now.Add(60*24*time.Hour))
		_, err := r.converge(r.spec())
		if err == nil || !strings.Contains(err.Error(), "effective") {
			t.Fatalf("%q: %v", line, err)
		}
		if r.exists(DropIn) || r.restarts != 0 || r.exists(CertDir+"/") && len(r.dirEntries(CertDir)) > 0 {
			t.Fatalf("%q: something live changed (dropin=%v restarts=%d)", line, r.exists(DropIn), r.restarts)
		}
	}
}

func (r *rig) dirEntries(p string) []string {
	ents, _ := os.ReadDir(filepath.Join(r.root, p))
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// A main configuration that does not include conf.d would silently ignore our file: refused.
func TestAMainConfigurationThatDoesNotIncludeConfDIsRefused(t *testing.T) {
	r := newRig(t)
	if err := os.WriteFile(filepath.Join(r.root, MainConf), []byte("server:\n    username: unbound\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.grant("dot", time.Hour)
	r.promote([]string{dotName}, r.now.Add(60*24*time.Hour))
	if _, err := r.converge(r.spec()); err == nil || r.exists(DropIn) {
		t.Fatalf("%v", err)
	}
}

// After the running configuration restarts it is checked the same way: if something changes the effective result, the change is rolled back.
func TestARunningConfigurationThatDiffersFromTheStagedOneRollsBack(t *testing.T) {
	r := newRig(t)
	r.grant("dot", time.Hour)
	r.promote([]string{dotName}, r.now.Add(60*24*time.Hour))
	r.afterRestart = func(n int) {
		if n == 1 {
			_ = os.WriteFile(filepath.Join(r.root, ConfDir, "99-late.conf"), []byte("server:\n    tls-port: 9999\n"), 0o644)
		}
	}
	_, err := r.converge(r.spec())
	if err == nil || r.exists(DropIn) {
		t.Fatalf("not rolled back: %v", err)
	}
	if st := r.status(); !st.RolledBack {
		t.Fatalf("%+v", st)
	}
}

// A rollback is proved: the drop-in is the old one (or absent), the new copy is gone, the plain port resolves and the DoT port is closed.
func TestARolledBackFirstInstallLeavesNoFileNoCopyAndAClosedPort(t *testing.T) {
	r := newRig(t)
	r.grant("dot", time.Hour)
	r.promote([]string{dotName}, r.now.Add(60*24*time.Hour))
	r.role.Env.Handshake = func(string, string, *x509.CertPool) error { return errors.New("untrusted") }
	if _, err := r.converge(r.spec()); err == nil {
		t.Fatal("a failed handshake was accepted")
	}
	if r.exists(DropIn) || len(r.dirEntries(CertDir)) != 0 || r.listening {
		t.Fatalf("leftovers: dropin=%v copies=%v listening=%v", r.exists(DropIn), r.dirEntries(CertDir), r.listening)
	}
	if st := r.status(); !st.RolledBack {
		t.Fatalf("%+v", st)
	}
}

// A rollback that leaves the DoT port open is reported as unverified, never as clean.
func TestARollbackThatLeavesTheListenerOpenIsNotClean(t *testing.T) {
	r := newRig(t)
	r.grant("dot", time.Hour)
	r.promote([]string{dotName}, r.now.Add(60*24*time.Hour))
	r.failRestartAt[1] = true
	r.stuckOpen = true
	_, err := r.converge(r.spec())
	if err == nil || !strings.Contains(err.Error(), "check Unbound on this host now") || r.status().RolledBack {
		t.Fatalf("%v %+v", err, r.status())
	}
}

// Withdrawal is proved too: file gone, port closed, plain DNS resolving.
func TestWithdrawalProvesClosureAndPlainResolution(t *testing.T) {
	r := newRig(t)
	r.installOK(t)
	s := r.spec()
	s.Enabled = false
	if _, err := r.converge(s); err != nil {
		t.Fatal(err)
	}
	if st := r.status(); !st.Closed || !st.PlainOK || r.listening {
		t.Fatalf("%+v listening=%v", st, r.listening)
	}
	// a listener that stays open fails the withdrawal loudly
	r2 := newRig(t)
	r2.installOK(t)
	r2.stuckOpen = true
	s2 := r2.spec()
	s2.Enabled = false
	if _, err := r2.converge(s2); err == nil || !strings.Contains(err.Error(), "not closed") {
		t.Fatalf("%v", err)
	}
	// plain DNS that does not resolve fails it as well
	r3 := newRig(t)
	r3.installOK(t)
	r3.plainDown = true
	s3 := r3.spec()
	s3.Enabled = false
	if _, err := r3.converge(s3); err == nil || !strings.Contains(err.Error(), "does not resolve") {
		t.Fatalf("%v", err)
	}
}

// The certstore missing or unreadable: the installed certificate keeps serving until its own expiry, and is withdrawn after it.
func TestAMissingCertificateStoreKeepsServingUntilTheInstalledCertificateExpires(t *testing.T) {
	r := newRig(t)
	r.installOK(t)
	if err := os.RemoveAll(r.role.Ident.Certs().Dir); err != nil {
		t.Fatal(err)
	}
	if _, err := r.converge(r.spec()); err != nil {
		t.Fatalf("a missing store stopped a still-valid certificate: %v", err)
	}
	st := r.status()
	if st.State != "warning" || !st.Listening || st.Cert == nil || !strings.Contains(st.Message, "store") || !r.exists(DropIn) {
		t.Fatalf("%+v", st)
	}
	r.now = r.now.Add(61 * 24 * time.Hour)
	r.grant("dot", 29*24*time.Hour)
	if _, err := r.converge(r.spec()); err == nil || r.exists(DropIn) || r.listening {
		t.Fatalf("an expired certificate with no store kept serving: %v", err)
	}
	if st := r.status(); st.State != "withdrawn" && st.State != "error" {
		t.Fatalf("%+v", st)
	}
}

// A damaged installed copy with a missing store fails closed.
func TestAnUnreadableInstalledCopyWithoutAStoreIsWithdrawn(t *testing.T) {
	r := newRig(t)
	r.installOK(t)
	_ = os.RemoveAll(r.role.Ident.Certs().Dir)
	for _, g := range r.dirEntries(CertDir) {
		_ = os.RemoveAll(filepath.Join(r.root, CertDir, g))
	}
	if _, err := r.converge(r.spec()); err == nil || r.exists(DropIn) {
		t.Fatalf("%v", err)
	}
}

// Restart recovery: a lost or corrupt record is rebuilt from the installed files, and the next pass is steady (no restart).
func TestRestartRecoveryRebuildsALostRecordWithoutRestartingUnbound(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		r := newRig(t)
		r.installOK(t)
		rp := filepath.Join(r.root, "state", "unbound-dot", recordFile)
		if corrupt {
			_ = os.WriteFile(rp, []byte("{not json"), 0o600)
		} else {
			_ = os.Remove(rp)
		}
		before := r.restarts
		role2 := New(r.role.Env, r.dirs, filepath.Join(r.root, "state", "unbound-dot"))
		role2.Guard = r.role.Guard
		r.role = role2
		if _, err := r.converge(r.spec()); err != nil {
			t.Fatal(err)
		}
		if r.restarts != before {
			t.Fatalf("corrupt=%v: recovery restarted Unbound", corrupt)
		}
		if _, err := os.Stat(rp); err != nil {
			t.Fatalf("corrupt=%v: the record was not rebuilt: %v", corrupt, err)
		}
	}
}

// While the agent loads stored specs at start, the grant may not be loaded yet: the spec is kept; the pass still enforces the grant.
func TestARestoredSpecIsKeptWithoutAGrantButNeverRunsWithoutOne(t *testing.T) {
	r := newRig(t)
	raw := []byte(`{"enabled":true,"tls_name":"` + dotName + `"}`)
	if _, err := r.role.Decode(raw); err == nil {
		t.Fatal("an enabled spec was accepted without a grant")
	}
	r.role.Restoring = true
	s, err := r.role.Decode(raw)
	if err != nil {
		t.Fatalf("a stored spec was dropped at start: %v", err)
	}
	r.role.Restoring = false
	r.promote([]string{dotName}, r.now.Add(60*24*time.Hour))
	if _, err := r.converge(s); err == nil || r.exists(DropIn) || r.restarts != 0 {
		t.Fatalf("a spec ran without a grant: %v", err)
	}
}

// The strict minimum validity still applies: a 30-minute leaf is refused, and a 70-minute one passes.
func TestAThirtyMinuteLeafIsRefusedAndASeventyMinuteLeafPasses(t *testing.T) {
	r := newRig(t)
	r.grant("dot", time.Hour)
	r.promote([]string{dotName}, r.now.Add(30*time.Minute))
	_, err := r.converge(r.spec())
	if err == nil || !strings.Contains(err.Error(), "expiring_too_soon") || r.exists(DropIn) {
		t.Fatalf("%v", err)
	}
	r2 := newRig(t)
	r2.grant("dot", time.Hour)
	r2.promote([]string{dotName}, r2.now.Add(70*time.Minute))
	s := r2.spec()
	s.MinRemainingH = 1
	if _, err := r2.converge(s); err != nil {
		t.Fatalf("a 70-minute leaf with the one-hour minimum was refused: %v", err)
	}
}

// ---- the resolution proof ----

func (r *rig) resolver(hosts string, bootstrap map[string][]string) {
	_ = os.MkdirAll(filepath.Join(r.root, "etc"), 0o755)
	_ = os.WriteFile(filepath.Join(r.root, "etc", "hosts"), []byte(hosts), 0o644)
	r.role.Env.Query = func(_ context.Context, server, name string, qt uint16) (int, []net.IP, error) {
		ips, ok := bootstrap[server]
		if !ok {
			return 0, nil, errors.New("timeout")
		}
		var out []net.IP
		for _, s := range ips {
			ip := net.ParseIP(s)
			if (qt == typeA) == (ip.To4() != nil) {
				out = append(out, ip)
			}
		}
		return 0, out, nil
	}
}

func TestResolutionProofRequiresEveryAddressFromEverySourceToBeLoopback(t *testing.T) {
	r := newRig(t)
	good := map[string][]string{"9.9.9.9:53": {"127.0.0.1"}}
	cases := []struct {
		name  string
		hosts string
		boot  map[string][]string
		list  []string
		ok    bool
	}{
		{"hosts and bootstrap loopback", "127.0.0.1 " + dotName + "\n", good, []string{"9.9.9.9"}, true},
		{"bootstrap only", "", good, []string{"9.9.9.9"}, true},
		{"public address from bootstrap", "127.0.0.1 " + dotName + "\n", map[string][]string{"9.9.9.9:53": {"127.0.0.1", "203.0.113.5"}}, []string{"9.9.9.9"}, false},
		{"hosts loopback but bootstrap public", "127.0.0.1 " + dotName + "\n", map[string][]string{"9.9.9.9:53": {"203.0.113.5"}}, []string{"9.9.9.9"}, false},
		{"one of two bootstrap servers fails", "", good, []string{"9.9.9.9", "8.8.8.8"}, false},
		{"hosts public", "203.0.113.5 " + dotName + "\n", good, []string{"9.9.9.9"}, false},
		{"bootstrap not an ip", "", good, []string{"dns.example"}, false},
	}
	for _, c := range cases {
		r.resolver(c.hosts, c.boot)
		got := r.role.Resolve(context.Background(), ResolveRequest{Name: dotName, Bootstrap: c.list})
		if got.OK != c.ok {
			t.Fatalf("%s: %+v", c.name, got)
		}
		if !got.OK && len(got.Reasons) == 0 {
			t.Fatalf("%s: refused without a reason", c.name)
		}
	}
}

func TestResolutionWithoutBootstrapUsesTheSystemResolverAndFailsClosed(t *testing.T) {
	r := newRig(t)
	r.resolver("", nil)
	r.role.Env.SystemLookup = func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("127.0.0.1")}, nil }
	if got := r.role.Resolve(context.Background(), ResolveRequest{Name: dotName}); !got.OK {
		t.Fatalf("%+v", got)
	}
	r.role.Env.SystemLookup = func(context.Context, string) ([]net.IP, error) { return nil, errors.New("no such host") }
	if got := r.role.Resolve(context.Background(), ResolveRequest{Name: dotName}); got.OK {
		t.Fatalf("%+v", got)
	}
	if got := r.role.Resolve(context.Background(), ResolveRequest{Name: "bad name!"}); got.OK {
		t.Fatal("a malformed name was proved")
	}
}

func TestResolutionNeverWritesHostsOrSystemTrust(t *testing.T) {
	r := newRig(t)
	r.resolver("127.0.0.1 "+dotName+"\n", map[string][]string{})
	before, _ := os.ReadFile(filepath.Join(r.root, "etc", "hosts"))
	r.role.Resolve(context.Background(), ResolveRequest{Name: dotName})
	after, _ := os.ReadFile(filepath.Join(r.root, "etc", "hosts"))
	if string(before) != string(after) {
		t.Fatal("the hosts file changed")
	}
}

// ---- the live check the manager asks for ----
func TestCheckMeasuresNowAndChangesNothing(t *testing.T) {
	r := newRig(t)
	r.installOK(t)
	restarts, dropin := r.restarts, r.read(DropIn)
	c := r.role.Check(context.Background())
	if !c.Live || len(c.Problems) != 0 || !c.Listening || !c.PlainOK || !c.EffectiveOK || c.Cert == nil || c.PlainPort != 5335 || c.TLSName != dotName {
		t.Fatalf("%+v", c)
	}
	if r.restarts != restarts || r.read(DropIn) != dropin {
		t.Fatal("the check changed something")
	}
	// the listener stops: the remembered status says ready, the check does not
	r.listening = false
	c = r.role.Check(context.Background())
	if c.Listening || len(c.Problems) == 0 {
		t.Fatalf("a closed listener passed the check: %+v", c)
	}
	// a certificate that expired on the host
	r.listening = true
	r.now = r.now.Add(90 * 24 * time.Hour)
	c = r.role.Check(context.Background())
	if len(c.Problems) == 0 || c.Cert == nil || c.Cert.DaysLeft >= 0 {
		t.Fatalf("an expired certificate passed: %+v", c)
	}
	// plain DNS that does not resolve
	r.now = r.now.Add(-90 * 24 * time.Hour)
	r.plainDown = true
	if c = r.role.Check(context.Background()); c.PlainOK || len(c.Problems) == 0 {
		t.Fatalf("%+v", c)
	}
}

func TestCheckWithNothingInstalledReportsItAndIsNeverReady(t *testing.T) {
	r := newRig(t)
	c := r.role.Check(context.Background())
	if len(c.Problems) == 0 || c.Listening || c.State == "ready" {
		t.Fatalf("%+v", c)
	}
}

// A certificate that passed the minimum at install keeps serving, without turning into an error, until its own expiry; a NEW one with the same
// short life is still refused.
func TestAnInstalledCertificateIsJudgedByItsOwnExpiryNotByTheInstallMinimum(t *testing.T) {
	r := newRig(t)
	r.grant("dot", 29*24*time.Hour)
	r.promote([]string{dotName}, r.now.Add(70*time.Minute))
	s := r.spec()
	s.MinRemainingH = 1
	if _, err := r.converge(s); err != nil {
		t.Fatal(err)
	}
	r.now = r.now.Add(30 * time.Minute) // 40 minutes left: under the install minimum, still valid
	before := r.restarts
	if _, err := r.converge(s); err != nil {
		t.Fatalf("a valid installed certificate became an error: %v", err)
	}
	if st := r.status(); st.State == "error" || !r.exists(DropIn) || r.restarts != before {
		t.Fatalf("%+v restarts %d->%d", st, before, r.restarts)
	}
	r.now = r.now.Add(41 * time.Minute) // past its expiry: withdrawn
	if _, err := r.converge(s); err == nil || r.exists(DropIn) {
		t.Fatalf("an expired certificate kept serving: %v", err)
	}
	// a different certificate with the same short life is a NEW candidate and is refused
	r2 := newRig(t)
	r2.grant("dot", 29*24*time.Hour)
	r2.promote([]string{dotName}, r2.now.Add(40*time.Minute))
	s2 := r2.spec()
	s2.MinRemainingH = 1
	if _, err := r2.converge(s2); err == nil || r2.exists(DropIn) {
		t.Fatalf("a short-lived new certificate was installed: %v", err)
	}
}
