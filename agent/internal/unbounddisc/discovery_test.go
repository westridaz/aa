package unbounddisc

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"adguard-admin/agent/internal/execx"
)

func (f *fixture) useTLSPort(p int) {
	f.opts["interface"] = []string{"127.0.0.1@5335", fmt.Sprintf("127.0.0.1@%d", p), "::1@5335", fmt.Sprintf("::1@%d", p)}
	f.opts["tls-port"] = []string{fmt.Sprint(p)}
}

func discover(f *fixture) Observation {
	f.t.Helper()
	done := make(chan Observation, 1)
	go func() { done <- Discover(context.Background(), f.env()) }()
	select {
	case o := <-done:
		return o
	case <-time.After(20 * time.Second):
		f.t.Fatal("discovery did not finish (a key file may have been opened)")
	}
	return Observation{}
}

func TestUbuntu2604ReferenceInstallation(t *testing.T) {
	f := newFixture(t)
	f.useTLSPort(f.serveTLS())
	o := discover(f)
	if o.State != StateDiscoveredUnmanaged || o.StateReason != "distribution_package" {
		t.Fatalf("state %s/%s", o.State, o.StateReason)
	}
	if o.Host.OSID != "ubuntu" || o.Host.VersionID != "26.04" || o.Host.Codename != "resolute" || !o.Host.Systemd || o.Host.Arch != "amd64" {
		t.Fatalf("host %+v", o.Host)
	}
	if o.Package.Source != "distribution_package" || o.Package.Version != "1.24.2" || o.Package.BinaryPath != "/usr/sbin/unbound" {
		t.Fatalf("package %+v", o.Package)
	}
	var names []string
	for _, p := range o.Package.Packages {
		names = append(names, p.Name+"="+p.Version)
	}
	if strings.Join(names, ",") != "dns-root-data=2025080400build1,unbound=1:1.24.2-1ubuntu2.4" {
		t.Fatalf("packages %v (no separate unbound-anchor or libunbound8 must be invented)", names)
	}
	if o.Service.ActiveState != "active" || o.Service.UnitFileState != "enabled" || o.Service.MainPID != 4064 || len(o.Service.DropIns) != 0 {
		t.Fatalf("service %+v", o.Service)
	}
	s := o.Settings
	if s.Threads != 2 || s.MsgCacheBytes != 134217728 || s.RRsetCacheBytes != 268435456 || s.Prefetch != "yes" || s.ServeExpired != "yes" || s.QnameMinimisation != "yes" {
		t.Fatalf("settings %+v", s)
	}
	if len(s.PlainPorts) != 1 || s.PlainPorts[0] != 5335 || len(s.TLSPorts) != 1 {
		t.Fatalf("ports %+v %+v", s.PlainPorts, s.TLSPorts)
	}
	if !s.DNSSEC.AutoTrustAnchor.Exists || s.DNSSEC.RootHints.Path != "/usr/share/dns/root.hints" || s.DNSSEC.ValidatorModule != "present" {
		t.Fatalf("dnssec %+v", s.DNSSEC)
	}
	// IPv4 and IPv6 loopback listeners, two sockets each for the two workers
	got := map[string]int{}
	for _, l := range o.Listeners {
		if !l.Loopback {
			t.Fatalf("non-loopback %+v", l)
		}
		got[fmt.Sprintf("%s|%d|%s|%s", l.Address, l.Port, l.Proto, l.Role)] = l.Sockets
		if l.Address == "127.0.0.53" {
			t.Fatal("another program's socket was reported as Unbound's")
		}
	}
	for _, want := range []string{"127.0.0.1|5335|udp|plain", "127.0.0.1|5335|tcp|plain", "::1|5335|udp|plain", "::1|5335|tcp|plain",
		fmt.Sprintf("127.0.0.1|%d|tcp|tls", f.tlsPort), fmt.Sprintf("::1|%d|tcp|tls", f.tlsPort)} {
		if got[want] != 2 {
			t.Fatalf("listener %s sockets=%d, want 2 (two workers); all: %v", want, got[want], got)
		}
	}
	if !o.Control.Enabled || !o.Control.Reachable || o.Control.Threads != 2 || o.Control.Version != "1.24.2" || o.Control.UptimeS != 230543 {
		t.Fatalf("control %+v", o.Control)
	}
	if len(o.Certificates) != 1 {
		t.Fatalf("certs %d", len(o.Certificates))
	}
	c := o.Certificates[0]
	if !c.Parsed || c.Subject != "CN=localhost" || c.Issuer != "CN=FourNine Unbound Local CA" || !c.CoversLoopback || c.Expired || c.DaysRemaining < 300 || c.SHA256 == "" {
		t.Fatalf("cert %+v", c)
	}
	if c.Key.Path != "/etc/unbound/certs/unbound.key" || !c.Key.Exists || c.Key.Mode != "0640" || c.KeyMatch != "not_verified" {
		t.Fatalf("key facts %+v", c.Key)
	}
	if len(c.TLS) != 2 {
		t.Fatalf("tls probes %+v", c.TLS)
	}
	for _, p := range c.TLS {
		if p.Status != CheckPass || !p.ServedMatchesFile || p.VerifiedWith != "system_roots_and_local_issuer" || p.Version != "TLS 1.3" {
			t.Fatalf("probe %+v", p)
		}
	}
	// six statements, kept apart
	ck := o.Checks
	if ck.ConfigValid.Status != CheckPass || ck.ProcessRunning.Status != CheckPass || ck.TransportVerified.Status != CheckPass {
		t.Fatalf("checks %+v", ck)
	}
	if ck.SocketsListening.Status != CheckPass {
		t.Fatalf("sockets %+v", ck.SocketsListening)
	}
	if ck.DNSResolution.Status != CheckNotChecked || ck.DNSSECValidation.Status != CheckNotChecked {
		t.Fatalf("a discovery that sends no query must not claim resolution or DNSSEC: %+v %+v", ck.DNSResolution, ck.DNSSECValidation)
	}
	if o.System.ResolvConf != "symlink" || o.System.ResolvConfTarget != "/run/systemd/resolve/resolv.conf" || o.System.SystemdResolved != "active" {
		t.Fatalf("system %+v", o.System)
	}
	for _, cf := range o.Conflicts {
		if cf.Severity == "error" || cf.Code == "listens_on_port_53" || cf.Code == "non_loopback_listener" {
			t.Fatalf("unexpected conflict %+v", cf)
		}
	}
	if len(o.Config.Files) != 4 || o.Config.Files[0].Kind != "main" {
		t.Fatalf("files %+v", o.Config.Files)
	}
	for _, cf := range o.Config.Files {
		if cf.SHA256 == "" {
			t.Fatalf("configuration file without hash: %+v", cf)
		}
	}
	if len(o.DiscoveryHash) != 64 {
		t.Fatal("no discovery hash")
	}
}

func TestNotInstalled(t *testing.T) {
	f := newFixture(t)
	_ = os.RemoveAll(f.p("/etc/unbound"))
	_ = os.Remove(f.p("/usr/sbin/unbound"))
	f.dpkgOut, f.dpkgS = "", ""
	f.unitState = "ActiveState=inactive\nSubState=dead\nUnitFileState=\nMainPID=0\n"
	f.ssLines = func(int, int) string { return "" }
	o := discover(f)
	if o.State != StateNotInstalled {
		t.Fatalf("state %s", o.State)
	}
	if o.Checks.ConfigValid.Status != CheckNotChecked || o.Checks.ProcessRunning.Status != CheckNotChecked {
		t.Fatalf("an absent Unbound must not look checked or failed: %+v", o.Checks)
	}
	if len(o.Conflicts) != 0 || len(o.Certificates) != 0 {
		t.Fatalf("%+v %+v", o.Conflicts, o.Certificates)
	}
}

func TestUnsupportedInstallations(t *testing.T) {
	t.Run("binary without package", func(t *testing.T) {
		f := newFixture(t)
		f.dpkgOut, f.dpkgS = "", ""
		o := discover(f)
		if o.State != StateExistingUnsupported || o.StateReason != "binary_without_distribution_package" || o.Package.Source != "binary_without_package" {
			t.Fatalf("%s %s %s", o.State, o.StateReason, o.Package.Source)
		}
	})
	t.Run("package name but a different binary owner", func(t *testing.T) {
		f := newFixture(t)
		f.dpkgS = "some-other-package: /usr/sbin/unbound\n"
		if o := discover(f); o.State != StateExistingUnsupported {
			t.Fatalf("%s", o.State)
		}
	})
	t.Run("no systemd", func(t *testing.T) {
		f := newFixture(t)
		_ = os.RemoveAll(f.p("/run/systemd"))
		if o := discover(f); o.State != StateExistingUnsupported || o.StateReason != "no_systemd" {
			t.Fatalf("%s %s", o.State, o.StateReason)
		}
	})
	t.Run("not a Debian family system", func(t *testing.T) {
		f := newFixture(t)
		f.mk("/etc/os-release", "ID=fedora\nVERSION_ID=41\n", 0o644)
		if o := discover(f); o.State != StateExistingUnsupported || o.StateReason != "not_debian_family" {
			t.Fatalf("%s %s", o.State, o.StateReason)
		}
	})
}

func TestNeverReadsPrivateKeysAndNeverEchoesConfiguration(t *testing.T) {
	f := newFixture(t) // unbound.key is a FIFO: opening it would block, and discover() fails the test after 20 s
	f.useTLSPort(f.serveTLS())
	// a certificate file that also holds a private key block is not parsed at all
	f.opts["tls-service-pem"] = []string{"/etc/unbound/certs/combined.pem"}
	f.mk("/etc/unbound/certs/combined.pem", string(readFile(t, f.p("/etc/unbound/certs/unbound.crt")))+"-----BEGIN PRIVATE KEY-----\nTOP-SECRET-COMBINED\n-----END PRIVATE KEY-----\n", 0o600)
	o := discover(f)
	raw, _ := json.Marshal(o)
	for _, bad := range []string{"TOP-SECRET", "PRIVATE KEY", "hunter2", "BEGIN CERTIFICATE", "BEGIN"} {
		if strings.Contains(string(raw), bad) {
			t.Fatalf("observation contains %q", bad)
		}
	}
	c := o.Certificates[0]
	if c.Parsed || !strings.Contains(c.Problem, "key material") {
		t.Fatalf("a file with key material must be ignored, got %+v", c)
	}
	for _, cf := range o.Config.Files {
		if strings.Contains(cf.Path, "local-ca.key") {
			t.Fatalf("a key file entered the configuration inventory: %+v", cf)
		}
	}
	if o.Certificates[0].SHA256 != "" || len(o.Certificates[0].TLS) != 0 {
		t.Fatal("nothing may be derived from a file holding key material")
	}
}

func readFile(t *testing.T, p string) []byte {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMalformedConfigurationIsReportedWithoutEchoingValues(t *testing.T) {
	f := newFixture(t)
	f.checkconf = 1
	f.checkOut = "[1797421428] unbound-checkconf[1:0] error: /etc/unbound/unbound.conf.d/x.conf:2: unknown keyword 'hunter2-password'\nfatal error: read failed\n"
	f.mk("/etc/unbound/unbound.conf.d/zz-broken.conf", "server:\n  include: \"/etc/unbound/does-not-exist.conf\"\n  garbage ::: \x00\xff\n", 0o644)
	f.mk("/etc/unbound/unbound.conf.d/zz-relative.conf", "include: relative.conf\n", 0o644)
	o := discover(f)
	if o.State != StateDiscoveredUnmanaged {
		t.Fatalf("a broken configuration is still a discovered installation: %s", o.State)
	}
	if o.Checks.ConfigValid.Status != CheckFail || !o.Config.Validation.Ran || o.Config.Validation.Valid {
		t.Fatalf("%+v", o.Checks.ConfigValid)
	}
	raw, _ := json.Marshal(o)
	if strings.Contains(string(raw), "hunter2") {
		t.Fatal("a quoted value from the configuration reached the observation")
	}
	issues := strings.Join(o.Config.IncludeIssues, "|")
	if !strings.Contains(issues, "does not exist") || !strings.Contains(issues, "relative include") {
		t.Fatalf("include issues %v", o.Config.IncludeIssues)
	}
	found := false
	for _, c := range o.Conflicts {
		found = found || c.Code == "config_invalid"
	}
	if !found {
		t.Fatalf("no config_invalid conflict: %+v", o.Conflicts)
	}
}

func TestIncludeHandlingIsBounded(t *testing.T) {
	f := newFixture(t)
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "evil.conf"), []byte("server:\n  num-threads: 99\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.mk("/opt/evil.conf", "server:\n  num-threads: 99\n", 0o644)
	// symlink leaving the tree, a loop, a directory symlink, an include outside the tree
	if err := os.Symlink(filepath.Join(outside, "evil.conf"), f.p("/etc/unbound/unbound.conf.d/zz-evil.conf")); err != nil {
		t.Fatal(err)
	}
	f.mk("/etc/unbound/unbound.conf.d/zz-loop.conf", "include: \"/etc/unbound/unbound.conf.d/zz-loop.conf\"\ninclude: \"/etc/unbound/unbound.conf\"\n", 0o644)
	f.mk("/etc/unbound/unbound.conf.d/zz-out.conf", "include: \"/opt/evil.conf\"\n", 0o644)
	o := discover(f)
	for _, cf := range o.Config.Files {
		if strings.Contains(cf.Path, "zz-evil") && (cf.SHA256 != "" || cf.Note != "symlink_outside_tree_not_read") {
			t.Fatalf("a symlink out of the tree was followed: %+v", cf)
		}
	}
	n := map[string]int{}
	for _, cf := range o.Config.Files {
		n[cf.Path]++
	}
	for p, c := range n {
		if c != 1 {
			t.Fatalf("%s listed %d times (loop not cut)", p, c)
		}
	}
	if !strings.Contains(strings.Join(o.Config.IncludeIssues, "|"), "outside /etc/unbound") {
		t.Fatalf("issues %v", o.Config.IncludeIssues)
	}
}

func TestFailuresAndTimeoutsDoNotPanicOrHang(t *testing.T) {
	f := newFixture(t)
	f.fake.Handler = func(string, []string) execx.Result { return execx.Result{Err: fmt.Errorf("boom")} }
	o := discover(f)
	if o.State == "" || o.DiscoveryHash == "" {
		t.Fatalf("%+v", o)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	o = Discover(ctx, f.env())
	if !o.Truncated {
		t.Fatal("a cancelled discovery must say it is truncated")
	}
}

func TestOutputIsBounded(t *testing.T) {
	f := newFixture(t)
	huge := strings.Repeat("x", 3<<20)
	f.opts["interface"] = []string{huge}
	vals := make([]string, 500)
	for i := range vals {
		vals[i] = "10.0.0." + fmt.Sprint(i%250) + "/32 allow " + huge[:300]
	}
	f.opts["access-control"] = vals
	f.control = huge
	o := discover(f)
	raw, _ := json.Marshal(o)
	if len(raw) > 128<<10 {
		t.Fatalf("observation is %d bytes", len(raw))
	}
	if len(o.Config.Effective["access-control"]) > maxValues {
		t.Fatal("value list not capped")
	}
}

func TestOnlyAllowListedCommandsRun(t *testing.T) {
	r := Checked{Inner: &execx.Fake{}}
	for _, bad := range [][]string{
		{"sh", "-c", "id"}, {"systemctl", "restart", "unbound"}, {"systemctl", "show", "ssh", "-p", "ActiveState"},
		{"systemctl", "show", "unbound", "-p", "Environment"}, {"systemctl", "enable", "unbound"},
		{"unbound-control", "reload"}, {"unbound-control", "stop"}, {"unbound-control", "status", "extra"},
		{"unbound-checkconf", "/etc/shadow"}, {"unbound-checkconf", "-o", "chroot; id", MainConfig}, {"unbound-checkconf", "-o", "auth-zone", MainConfig},
		{"unbound-anchor", "-a", "/var/lib/unbound/root.key"}, {"apt-get", "install", "unbound"}, {"dpkg", "-i", "x.deb"}, {"dpkg", "-S", "/etc/shadow"},
		{"dpkg-query", "-W", "-f", "${Package}", "unbound"}, {"dpkg-query", "-W", "-f", PackageFormat, "bash"},
		{"ss", "-K"}, {"unbound", "-V"}, {"cat", "/etc/unbound/unbound.conf"}, {"sha256sum", "/etc/unbound/certs/unbound.key"},
	} {
		if _, _, err := r.Run(context.Background(), bad[0], bad[1:]...); err == nil || !strings.Contains(err.Error(), ErrNotAllowed.Error()) {
			t.Errorf("%v was not refused: %v", bad, err)
		}
	}
	for _, good := range [][]string{
		{"systemctl", "show", "unbound", "-p", "ActiveState", "-p", "MainPID"}, {"unbound-control", "status"}, {"unbound-checkconf", MainConfig},
		{"unbound-checkconf", "-o", "interface", MainConfig}, {"ss", "-H", "-lntup"}, {"dpkg", "-S", "/usr/sbin/unbound"},
		append([]string{"dpkg-query", "-W", "-f", PackageFormat}, PackagePatterns...),
	} {
		if _, _, err := r.Run(context.Background(), good[0], good[1:]...); err != nil {
			t.Errorf("%v refused: %v", good, err)
		}
	}
}

// Every command a full discovery issues is allow-listed, and none of them can change anything.
func TestDiscoveryIssuesOnlyReadOnlyCommands(t *testing.T) {
	f := newFixture(t)
	f.useTLSPort(f.serveTLS())
	discover(f)
	if len(f.fake.Calls) == 0 {
		t.Fatal("no commands recorded")
	}
	for _, c := range f.fake.Calls {
		if !allowed(c.Name, c.Args) {
			t.Fatalf("not allow-listed: %s", c.Joined())
		}
		j := c.Joined()
		for _, verb := range []string{"restart", "reload", "start", "stop", "enable", "disable", "install", "remove", "upgrade", "anchor", "mask", "daemon-reexec"} {
			if strings.Contains(" "+j+" ", " "+verb+" ") {
				t.Fatalf("mutating word %q in %s", verb, j)
			}
		}
	}
}

// Repeated discovery changes nothing it looked at, and an unchanged host hashes identically.
func TestRepeatedDiscoveryIsReadOnlyAndStable(t *testing.T) {
	f := newFixture(t)
	f.useTLSPort(f.serveTLS())
	before := snapshot(t, f.root)
	a := discover(f)
	f.unitState = strings.Replace(f.unitState, "MainPID=4064", "MainPID=4064", 1)
	b := discover(f)
	after := snapshot(t, f.root)
	if before != after {
		t.Fatalf("discovery changed the file tree:\n%s\n---\n%s", before, after)
	}
	if a.DiscoveryHash != b.DiscoveryHash {
		t.Fatal("hash not stable across repeated discovery of an unchanged host")
	}
	// clock, PID, uptime and start time do not move the hash
	f.unitState = strings.Replace(f.unitState, "MainPID=4064", "MainPID=9999", 1)
	f.unitState = strings.Replace(f.unitState, "11:02:13", "23:59:59", 1)
	f.control = strings.Replace(f.control, "230543", "5", 1)
	if c := discover(f); c.DiscoveryHash != a.DiscoveryHash {
		t.Fatal("PID, start time or uptime changed the hash")
	}
	// but a change to an operator configuration file does
	f.mk("/etc/unbound/unbound.conf.d/fournine.conf", "server:\n  interface: 127.0.0.1@5335\n  num-threads: 3\n", 0o644)
	if d := discover(f); d.DiscoveryHash == a.DiscoveryHash {
		t.Fatal("a configuration change did not change the hash")
	}
	// and so does a changed effective listener set
	f.mk("/etc/unbound/unbound.conf.d/fournine.conf", "server:\n  interface: 127.0.0.1@5335\n", 0o644)
	f.opts["interface"] = append(f.opts["interface"], "0.0.0.0@53")
	if e := discover(f); e.DiscoveryHash == a.DiscoveryHash {
		t.Fatal("an effective option change did not change the hash")
	}
}

func snapshot(t *testing.T, root string) string {
	var b strings.Builder
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		fmt.Fprintf(&b, "%s %v %d %d\n", strings.TrimPrefix(p, root), info.Mode(), info.Size(), info.ModTime().UnixNano())
		return nil
	})
	return b.String()
}

func TestConflictsAndTLSFailures(t *testing.T) {
	t.Run("listener on port 53 and a non-loopback address", func(t *testing.T) {
		f := newFixture(t)
		f.ssLines = func(int, int) string {
			return "udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:((\"unbound\",pid=1,fd=3))\ntcp LISTEN 0 0 [::]:53 [::]:* users:((\"unbound\",pid=1,fd=4))\n"
		}
		f.opts["interface"] = []string{"0.0.0.0"}
		o := discover(f)
		codes := ""
		for _, c := range o.Conflicts {
			codes += c.Code + ","
		}
		if !strings.Contains(codes, "listens_on_port_53") || !strings.Contains(codes, "non_loopback_listener") {
			t.Fatalf("conflicts %s", codes)
		}
		if o.Checks.SocketsListening.Status != CheckFail {
			t.Fatalf("%+v", o.Checks.SocketsListening)
		}
	})
	t.Run("key not readable by unbound, expired certificate", func(t *testing.T) {
		f := newFixture(t)
		f.issueLeaf("localhost", []string{"localhost"}, nil, time.Now().Add(-48*time.Hour))
		_ = os.Remove(f.p("/etc/unbound/certs/unbound.key"))
		f.mk("/etc/unbound/certs/unbound.key", "x", 0o600)
		o := discover(f)
		codes := ""
		for _, c := range o.Conflicts {
			codes += c.Code + ","
		}
		for _, want := range []string{"certificate_expired", "key_unreadable_by_unbound", "certificate_missing_loopback_san"} {
			if !strings.Contains(codes, want) {
				t.Fatalf("missing %s in %s", want, codes)
			}
		}
	})
	t.Run("handshake fails verification when the certificate is not from a trusted issuer", func(t *testing.T) {
		f := newFixture(t)
		_ = os.Remove(f.p("/etc/unbound/certs/local-ca.crt")) // no trust anchor next to the certificate
		f.useTLSPort(f.serveTLS())
		o := discover(f)
		if o.Checks.TransportVerified.Status != CheckFail {
			t.Fatalf("an unverifiable certificate must not pass: %+v", o.Checks.TransportVerified)
		}
		for _, p := range o.Certificates[0].TLS {
			if p.Status != CheckFail || p.VerifiedWith != "system_roots" {
				t.Fatalf("%+v", p)
			}
		}
	})
	t.Run("name not covered", func(t *testing.T) {
		f := newFixture(t)
		f.issueLeaf("localhost", []string{"localhost"}, nil, time.Now().AddDate(1, 0, 0)) // no IP SANs
		f.useTLSPort(f.serveTLS())
		o := discover(f)
		if o.Checks.TransportVerified.Status != CheckFail {
			t.Fatalf("an IP identity that is not in the certificate must fail: %+v", o.Checks.TransportVerified)
		}
	})
	t.Run("nothing listening on the TLS port", func(t *testing.T) {
		f := newFixture(t) // fixture ss lines claim 8535, nothing listens
		o := discover(f)
		if o.Checks.TransportVerified.Status != CheckFail {
			t.Fatalf("%+v", o.Checks.TransportVerified)
		}
	})
}

func TestNoTLSListenerLeavesTransportNotChecked(t *testing.T) {
	f := newFixture(t)
	f.opts["interface"] = []string{"127.0.0.1@5335", "::1@5335"}
	delete(f.opts, "tls-service-pem")
	delete(f.opts, "tls-service-key")
	o := discover(f)
	if o.Checks.TransportVerified.Status != CheckNotChecked || len(o.Certificates) != 0 {
		t.Fatalf("%+v %+v", o.Checks.TransportVerified, o.Certificates)
	}
}

func TestStoppedServiceReportsFailuresPerCheck(t *testing.T) {
	f := newFixture(t)
	f.unitState = "ActiveState=failed\nSubState=failed\nUnitFileState=enabled\nMainPID=0\n"
	f.ssLines = func(int, int) string { return "" }
	f.control = ""
	o := discover(f)
	if o.Checks.ConfigValid.Status != CheckPass || o.Checks.ProcessRunning.Status != CheckFail || o.Checks.SocketsListening.Status != CheckFail {
		t.Fatalf("one passing check must not imply another: %+v", o.Checks)
	}
	if o.Control.Reachable {
		t.Fatal("control cannot be reachable with no output")
	}
}

// The manager's tests load a sample produced by this agent code, so the two sides cannot drift apart unnoticed.
// Regenerate with: C1_CONTRACT_OUT=../backend/tests/golden/unbound_ubuntu2604.json go test ./internal/unbounddisc -run Contract
func TestEmitContractSample(t *testing.T) {
	out := os.Getenv("C1_CONTRACT_OUT")
	if out == "" {
		t.Skip("set C1_CONTRACT_OUT to write the sample")
	}
	f := newFixture(t)
	f.useTLSPort(f.serveTLS())
	o := discover(f)
	b, err := json.MarshalIndent(o, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
