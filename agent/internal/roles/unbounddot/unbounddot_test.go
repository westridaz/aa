package unbounddot

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"adguard-admin/agent/internal/activation"
	"adguard-admin/agent/internal/certstore"
	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/dotident"
	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/roles"
	"adguard-admin/agent/internal/roles/certificates"
	"adguard-admin/agent/internal/roles/dohgateway"
	"adguard-admin/agent/internal/services"
)

const (
	dotNamespace = "unbound.dot.test"
	dotName      = "host1.unbound.dot.test"
)

// ---- synthetic PKI (no real certificate or key anywhere) ----
type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newCA(t *testing.T) *ca {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic test ca"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, MaxPathLenZero: true,
		// R6.4.4: the shape the manager's private DoT CA has; the role accepts no other
		PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{dotNamespace}, ExcludedIPRanges: []*net.IPNet{dotident.IPv4Any, dotident.IPv6Any}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	p := x509.NewCertPool()
	p.AddCert(c)
	return &ca{c, k, p}
}

func (c *ca) issue(t *testing.T, names []string, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.cert, &k.PublicKey, c.key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.cert.Raw})...)
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
	return
}

// ---- a fake host whose TLS verification is real ----
type rig struct {
	t             *testing.T
	root          string
	dirs          config.Dirs
	ca            *ca
	role          *Role
	fake          *execx.Fake
	mu            sync.Mutex
	restarts      int
	checks        int
	failRestartAt map[int]bool // 1-based restart numbers that fail
	plainDown     bool
	listening     bool        // is the DoT port open: decided at each restart by whether our drop-in exists
	stuckOpen     bool        // the DoT port stays open whatever the drop-in says (a closure that fails)
	afterRestart  func(n int) // runs inside the Nth restart (to damage the effective configuration, say)
	chowns        []string
	now           time.Time
	grants        *activation.Store
	handshakes    []string
}

func newRig(t *testing.T) *rig {
	t.Helper()
	root := t.TempDir()
	r := &rig{t: t, root: root, ca: newCA(t), now: time.Now(), failRestartAt: map[int]bool{}}
	r.dirs = config.Dirs{Config: filepath.Join(root, "cfg"), State: filepath.Join(root, "state")}
	_ = os.MkdirAll(r.dirs.State, 0o700)
	r.fake = &execx.Fake{Handler: func(name string, args []string) execx.Result {
		r.mu.Lock()
		defer r.mu.Unlock()
		switch {
		case name == "systemctl" && len(args) > 0 && args[0] == "restart":
			r.restarts++
			if r.failRestartAt[r.restarts] {
				return execx.Result{Err: errors.New("restart failed")}
			}
			_, err := os.Stat(filepath.Join(r.root, DropIn))
			r.listening = err == nil
			if r.afterRestart != nil {
				r.afterRestart(r.restarts)
			}
		case name == "systemctl" && len(args) > 0 && args[0] == "is-active":
			return execx.Result{Stdout: "active\n"}
		case name == "unbound-checkconf":
			if len(args) >= 3 && args[0] == "-o" {
				return execx.Result{Stdout: r.emulate(args[2], args[1])}
			}
			r.checks++
			if r.confContains(args[0], "REFUSE") {
				return execx.Result{Err: errors.New("bad option")}
			}
		}
		return execx.Result{}
	}}
	mk := func(p string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mk(MainFrag)
	if err := os.WriteFile(filepath.Join(root, MainFrag), []byte("# managed\nserver:\n    interface: 127.0.0.1\n    port: 5335\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mk(MainConf)
	if err := os.WriteFile(filepath.Join(root, MainConf), []byte("server:\n    username: \"unbound\"\ninclude-toplevel: \""+ConfDir+"/*.conf\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.role = New(Env{
		Root: root, Run: r.fake, Now: func() time.Time { return r.now }, Roots: r.ca.pool,
		GID:   func() (int, error) { return 4242, nil },
		Chown: func(p string, uid, gid int) error { r.chowns = append(r.chowns, p); return nil },
		Dial: func(_ context.Context, addr string) error {
			if strings.HasSuffix(addr, ":8535") && !r.listening && !r.stuckOpen {
				return errors.New("connection refused")
			}
			return nil
		},
		Query: func(_ context.Context, server, name string, qt uint16) (int, []net.IP, error) {
			if r.plainDown {
				return 0, nil, errors.New("no answer")
			}
			return 0, []net.IP{net.ParseIP("198.41.0.4")}, nil
		},
		Sleep: func(time.Duration) {},
	}, r.dirs, filepath.Join(root, "state", "unbound-dot"))
	r.role.Env.Handshake = r.handshake
	r.listening = false
	r.grants = &activation.Store{Path: filepath.Join(root, "activation.json"), Now: func() time.Time { return r.now }}
	activation.Install(r.grants)
	t.Cleanup(func() { activation.Install(&activation.Store{Path: filepath.Join(t.TempDir(), "x")}) })
	return r
}

// handshake does a REAL TLS handshake (in memory) in which the server presents the files the drop-in names and the client verifies
// the chain and the host name against roots.
func (r *rig) handshake(addr, name string, roots *x509.CertPool) error {
	r.handshakes = append(r.handshakes, addr+" "+name)
	b, err := os.ReadFile(filepath.Join(r.root, DropIn))
	if err != nil {
		return err
	}
	pem := regexp.MustCompile(`tls-service-pem: "([^"]+)"`).FindStringSubmatch(string(b))
	key := regexp.MustCompile(`tls-service-key: "([^"]+)"`).FindStringSubmatch(string(b))
	if pem == nil || key == nil {
		return errors.New("the drop-in names no certificate")
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(r.root, pem[1]), filepath.Join(r.root, key[1]))
	if err != nil {
		return err
	}
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()
	go func() { _ = tls.Server(s, &tls.Config{Certificates: []tls.Certificate{pair}}).Handshake() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	return tls.Client(c, &tls.Config{ServerName: name, RootCAs: roots, MinVersion: tls.VersionTLS12}).Handshake()
}

func (r *rig) grant(kind string, d time.Duration) {
	r.t.Helper()
	if err := r.grants.Replace([]activation.Grant{{Kind: kind, Scope: activation.ScopeTest, ID: "TEST-1", Expires: r.now.Add(d)}}); err != nil {
		r.t.Fatal(err)
	}
}

// promote makes a synthetic certificate the live generation of this host's own DoT identity (R6.4.4: no longer the public certificate's store).
func (r *rig) promote(names []string, notAfter time.Time) string {
	r.t.Helper()
	cert, key := r.ca.issue(r.t, names, notAfter)
	st := r.role.Ident.Certs()
	info, err := certstore.Structural(cert, key)
	if err != nil {
		r.t.Fatal(err)
	}
	if _, err := st.Promote(cert, key, info); err != nil {
		r.t.Fatal(err)
	}
	return info.Fingerprint
}

func (r *rig) spec() *Spec {
	raw := `{"enabled":true,"tls_name":"` + dotName + `"}`
	s, err := r.role.Decode([]byte(raw))
	if err != nil {
		r.t.Fatal(err)
	}
	return s.(*Spec)
}

func (r *rig) converge(s any) (roles.Outcome, error) {
	return r.role.Converge(context.Background(), s, "", func(string, string) {})
}

func (r *rig) read(p string) string {
	b, _ := os.ReadFile(filepath.Join(r.root, p))
	return string(b)
}

func (r *rig) exists(p string) bool { _, err := os.Lstat(filepath.Join(r.root, p)); return err == nil }

func (r *rig) status() statusBody {
	b, _ := r.role.Status(context.Background(), nil, roles.Common{})
	return b.(statusBody)
}

func (r *rig) calls(sub string) int {
	n := 0
	for _, c := range r.fake.Calls {
		if strings.Contains(c.Joined(), sub) {
			n++
		}
	}
	return n
}

// ---- a small emulator of `unbound-checkconf -o` over the files of the fake host ----
func (r *rig) mapPath(p string) string {
	if strings.HasPrefix(p, "/etc/unbound") {
		return filepath.Join(r.root, p)
	}
	return p
}

func (r *rig) confFiles(main string) []string {
	b, err := os.ReadFile(main)
	if err != nil {
		return nil
	}
	files := []string{main}
	m := regexp.MustCompile(`include-toplevel:\s*"([^"]+)/\*\.conf"`).FindStringSubmatch(string(b))
	if m != nil {
		dir := r.mapPath(m[1])
		ents, _ := os.ReadDir(dir)
		var names []string
		for _, e := range ents {
			if strings.HasSuffix(e.Name(), ".conf") {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, n := range names {
			files = append(files, filepath.Join(dir, n))
		}
	}
	return files
}

func (r *rig) confContains(main, sub string) bool {
	for _, f := range r.confFiles(r.mapPath(main)) {
		if b, _ := os.ReadFile(f); strings.Contains(string(b), sub) {
			return true
		}
	}
	return false
}

func (r *rig) emulate(main, opt string) string {
	var vals []string
	for _, f := range r.confFiles(r.mapPath(main)) {
		b, _ := os.ReadFile(f)
		for _, l := range strings.Split(string(b), "\n") {
			l = strings.TrimSpace(l)
			if strings.HasPrefix(l, opt+":") {
				v := strings.TrimSpace(strings.TrimPrefix(l, opt+":"))
				if opt == "interface" {
					vals = append(vals, v)
				} else {
					vals = []string{v}
				}
			}
		}
	}
	return strings.Join(vals, "\n") + "\n"
}

// ---------------------------------------------------------------------------------------------------------------- tests

func TestDoTIsOffByDefaultAndNeedsTheDotGrant(t *testing.T) {
	r := newRig(t)
	if s, err := r.role.Decode([]byte(`{"enabled":false}`)); err != nil || s.(*Spec).Enabled {
		t.Fatalf("a disabled spec must always decode: %v", err)
	}
	if s, err := r.role.Decode([]byte(`{}`)); err != nil || s.(*Spec).Enabled {
		t.Fatalf("the default is off: %v %v", s, err)
	}
	raw := []byte(`{"enabled":true,"tls_name":"` + dotName + `"}`)
	if _, err := r.role.Decode(raw); err == nil {
		t.Fatal("an enabled spec was accepted with no grant at all")
	}
	for _, other := range []string{"doh", "doq"} {
		r.grant(other, time.Hour)
		if _, err := r.role.Decode(raw); err == nil {
			t.Fatalf("a %s grant was taken as a dot grant", other)
		}
	}
	r.grant("dot", time.Hour)
	if _, err := r.role.Decode(raw); err != nil {
		t.Fatalf("a dot grant was not enough: %v", err)
	}
	for _, bad := range []string{`{"enabled":true,"tls_name":"127.0.0.1"}`, `{"enabled":true}`, `{"enabled":true,"tls_name":"x y"}`, `{"enabled":true,"tls_name":"a.test","port":853}`} {
		if _, err := r.role.Decode([]byte(bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

// The grant for DoT must not switch anything else on.
func TestADotGrantDoesNotEnableDoHOrDoQ(t *testing.T) {
	r := newRig(t)
	r.grant("dot", time.Hour)
	if !activation.Authorized("dot") || activation.Authorized("doh") || activation.Authorized("doq") {
		t.Fatalf("the store authorizes more than dot: %+v", activation.Grants())
	}
	// the DoH gateway refuses an enabled spec
	gw := dohgateway.New(services.Host{})
	if _, err := gw.Decode([]byte(`{"enabled":true,"tls_name":"` + dotName + `"}`)); err == nil {
		t.Fatal("the DoH gateway accepted an enabled spec under a dot-only grant")
	}
	// production lock of the certificate role stays closed: it is the grant, not the build flag, that lets it run for DoT
	if certificates.Available {
		t.Fatal("the production certificate role lock was opened")
	}
	// and the status says so per protocol
	st := r.status()
	if !st.Authorized || st.DoHGrant || st.DoQGrant {
		t.Fatalf("status mixes protocols: %+v", st)
	}
	// withdrawing the grant closes DoT again
	r.grants.Now = func() time.Time { return r.now.Add(2 * time.Hour) }
	if activation.Authorized("dot") {
		t.Fatal("an expired grant still authorizes")
	}
}

func TestInstallStagesVerifiesAndOnlyBindsLoopback8535(t *testing.T) {
	r := newRig(t)
	r.grant("dot", time.Hour)
	fp := r.promote([]string{dotName}, r.now.Add(60*24*time.Hour))
	out, err := r.converge(r.spec())
	if err != nil || !out.Enabled {
		t.Fatalf("converge: %v %+v", err, out)
	}
	drop := r.read(DropIn)
	if !strings.HasPrefix(drop, Marker) || !strings.Contains(drop, "interface: 127.0.0.1@8535") || !strings.Contains(drop, "tls-port: 8535") {
		t.Fatalf("drop-in:\n%s", drop)
	}
	for _, bad := range []string{"0.0.0.0", "@53\n", ":5335", "port: 53", "::/0", "insecure"} {
		if strings.Contains(drop, bad) {
			t.Fatalf("the drop-in contains %q:\n%s", bad, drop)
		}
	}
	gen := CertDir + "/gen-" + fp[:12]
	if !strings.Contains(drop, gen+"/privkey.pem") || !strings.Contains(drop, gen+"/fullchain.pem") {
		t.Fatalf("drop-in does not name the generation copy:\n%s", drop)
	}
	for f, want := range map[string]os.FileMode{gen + "/privkey.pem": 0o640, gen + "/fullchain.pem": 0o640, gen: 0o750} {
		fi, err := os.Stat(filepath.Join(r.root, f))
		if err != nil || fi.Mode().Perm() != want {
			t.Fatalf("%s: %v %v", f, fi, err)
		}
	}
	if len(r.chowns) == 0 {
		t.Fatal("the copy was never given to the unbound group")
	}
	if r.checks != 2 || r.restarts != 1 { // the staged effective configuration, then the running one
		t.Fatalf("checkconf %d restarts %d", r.checks, r.restarts)
	}
	if len(r.handshakes) != 1 || r.handshakes[0] != "127.0.0.1:8535 "+dotName {
		t.Fatalf("handshakes: %v", r.handshakes)
	}
	st := r.status()
	if st.State != "ready" || !st.Listening || !st.PlainOK || st.Cert == nil || st.Cert.Fingerprint != fp {
		t.Fatalf("status: %+v", st)
	}
	// nothing in the status holds a key
	if b, _ := os.ReadFile(filepath.Join(r.root, "state", "unbound-dot", recordFile)); strings.Contains(string(b), "PRIVATE") {
		t.Fatal("the record holds key material")
	}
	// a second pass changes nothing and restarts nothing
	if _, err := r.converge(r.spec()); err != nil {
		t.Fatal(err)
	}
	if r.restarts != 1 {
		t.Fatalf("a steady pass restarted Unbound (%d restarts)", r.restarts)
	}
}

func TestIPv6LoopbackOnlyWhenTheManagedFragmentListensOnIt(t *testing.T) {
	r := newRig(t)
	if err := os.WriteFile(filepath.Join(r.root, MainFrag), []byte("server:\n    interface: 127.0.0.1\n    interface: ::1\n    port: 5335\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.grant("dot", time.Hour)
	r.promote([]string{dotName}, r.now.Add(60*24*time.Hour))
	if _, err := r.converge(r.spec()); err != nil {
		t.Fatal(err)
	}
	if d := r.read(DropIn); !strings.Contains(d, "interface: ::1@8535") || strings.Count(d, "interface:") != 2 {
		t.Fatalf("drop-in:\n%s", d)
	}
}

func TestStrictCertificateValidationRefusesBeforeAnythingChanges(t *testing.T) {
	cases := map[string]func(r *rig){
		"a certificate for another name":        func(r *rig) { r.promote([]string{"other.example.test"}, r.now.Add(60*24*time.Hour)) },
		"a certificate that is about to expire": func(r *rig) { r.promote([]string{dotName}, r.now.Add(2*time.Hour)) },
		"an untrusted chain": func(r *rig) {
			other := newCA(t)
			cert, key := other.issue(t, []string{dotName}, r.now.Add(60*24*time.Hour))
			info, _ := certstore.Structural(cert, key)
			if _, err := r.role.Ident.Certs().Promote(cert, key, info); err != nil {
				t.Fatal(err)
			}
		},
		"an empty store": func(r *rig) {},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.grant("dot", time.Hour)
			setup(r)
			if _, err := r.converge(r.spec()); err == nil {
				t.Fatal("accepted")
			}
			if r.exists(DropIn) || r.exists(CertDir) || r.restarts != 0 || r.checks != 0 {
				t.Fatalf("something changed: dropin=%v dir=%v restarts=%d checks=%d", r.exists(DropIn), r.exists(CertDir), r.restarts, r.checks)
			}
		})
	}
}

func TestAKeyThatDoesNotMatchIsNeverUsed(t *testing.T) {
	r := newRig(t)
	r.grant("dot", time.Hour)
	fp := r.promote([]string{dotName}, r.now.Add(60*24*time.Hour))
	// damage the stored key: the store no longer calls the generation intact
	gens := r.role.Ident.Certs().Generations()
	_, otherKey := r.ca.issue(t, []string{dotName}, r.now.Add(time.Hour*100))
	if err := os.WriteFile(gens[0].KeyPath(), otherKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.converge(r.spec()); err == nil || r.exists(DropIn) || r.restarts != 0 {
		t.Fatalf("a mismatched key was used (%s): %v", fp[:8], err)
	}
}

func TestACorruptHandshakeRollsBackToNothingAndProvesPlainDNS(t *testing.T) {
	r := newRig(t)
	r.grant("dot", time.Hour)
	r.promote([]string{dotName}, r.now.Add(60*24*time.Hour))
	// the client is told to expect a different name: a real verification failure
	r.role.Env.Handshake = func(addr, name string, roots *x509.CertPool) error {
		return r.handshake(addr, "wrong.example.test", roots)
	}
	if _, err := r.converge(r.spec()); err == nil || !strings.Contains(err.Error(), "restored") {
		t.Fatalf("expected a rolled-back failure: %v", err)
	}
	if r.exists(DropIn) || r.exists(CertDir+"/gen-") {
		t.Fatal("the failed change was left behind")
	}
	if entries, _ := os.ReadDir(filepath.Join(r.root, CertDir)); len(entries) != 0 {
		t.Fatalf("a certificate copy was left behind: %v", entries)
	}
	if r.restarts != 2 {
		t.Fatalf("expected the change restart and the rollback restart, got %d", r.restarts)
	}
	if st := r.status(); !st.RolledBack || st.State != "error" {
		t.Fatalf("status: %+v", st)
	}
}

func TestARestartFailureRollsBack(t *testing.T) {
	r := newRig(t)
	r.grant("dot", time.Hour)
	r.promote([]string{dotName}, r.now.Add(60*24*time.Hour))
	r.failRestartAt[1] = true
	if _, err := r.converge(r.spec()); err == nil || r.exists(DropIn) {
		t.Fatalf("restart failure not rolled back: %v", err)
	}
	if r.restarts != 2 {
		t.Fatalf("restarts %d", r.restarts)
	}
}

func TestARollbackThatCannotProvePlainDNSSaysSoLoudly(t *testing.T) {
	r := newRig(t)
	r.grant("dot", time.Hour)
	r.promote([]string{dotName}, r.now.Add(60*24*time.Hour))
	r.failRestartAt[1] = true
	r.plainDown = true
	_, err := r.converge(r.spec())
	if err == nil || !strings.Contains(err.Error(), "check Unbound on this host now") {
		t.Fatalf("an unverified rollback was reported as a clean one: %v", err)
	}
	if st := r.status(); st.RolledBack {
		t.Fatalf("status claims a verified rollback: %+v", st)
	}
}

func TestCheckconfRefusalChangesNothingLive(t *testing.T) {
	r := newRig(t)
	r.grant("dot", time.Hour)
	r.promote([]string{dotName}, r.now.Add(60*24*time.Hour))
	r.fake.Handler = func(name string, args []string) execx.Result {
		if name == "unbound-checkconf" {
			return execx.Result{Err: errors.New("syntax error")}
		}
		return execx.Result{Stdout: "active\n"}
	}
	if _, err := r.converge(r.spec()); err == nil || r.exists(DropIn) || r.calls("restart") != 0 {
		t.Fatalf("a refused configuration reached the host: %v", err)
	}
	if entries, _ := os.ReadDir(filepath.Join(r.root, CertDir)); len(entries) != 0 {
		t.Fatal("the staged copy was left behind")
	}
}

func TestRenewalReplacesTheCertificateAndKeepsTheLastKnownGood(t *testing.T) {
	r := newRig(t)
	r.grant("dot", 24*time.Hour)
	fp1 := r.promote([]string{dotName}, r.now.Add(60*24*time.Hour))
	if _, err := r.converge(r.spec()); err != nil {
		t.Fatal(err)
	}
	fp2 := r.promote([]string{dotName}, r.now.Add(90*24*time.Hour))
	if _, err := r.converge(r.spec()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.read(DropIn), "gen-"+fp2[:12]) || !r.exists(CertDir+"/gen-"+fp1[:12]) || !r.exists(CertDir+"/gen-"+fp2[:12]) {
		t.Fatal("renewal did not switch to the new copy while keeping the previous one")
	}
	fp3 := r.promote([]string{dotName}, r.now.Add(120*24*time.Hour))
	if _, err := r.converge(r.spec()); err != nil {
		t.Fatal(err)
	}
	if r.exists(CertDir+"/gen-"+fp1[:12]) || !r.exists(CertDir+"/gen-"+fp2[:12]) || !r.exists(CertDir+"/gen-"+fp3[:12]) {
		t.Fatal("the oldest copy was not pruned, or the last known good was")
	}
}

func TestAFailedRenewalPutsThePreviousCertificateBack(t *testing.T) {
	r := newRig(t)
	r.grant("dot", 24*time.Hour)
	fp1 := r.promote([]string{dotName}, r.now.Add(60*24*time.Hour))
	if _, err := r.converge(r.spec()); err != nil {
		t.Fatal(err)
	}
	before := r.read(DropIn)
	r.promote([]string{dotName}, r.now.Add(90*24*time.Hour))
	n := 0
	r.role.Env.Handshake = func(addr, name string, roots *x509.CertPool) error {
		n++
		if n == 1 {
			return errors.New("simulated failure of the new certificate")
		}
		return r.handshake(addr, name, roots)
	}
	if _, err := r.converge(r.spec()); err == nil {
		t.Fatal("a failing renewal was accepted")
	}
	if r.read(DropIn) != before || !r.exists(CertDir+"/gen-"+fp1[:12]) {
		t.Fatal("the previous drop-in or copy is not back")
	}
	rec, _ := r.role.loadRecord()
	if rec == nil || rec.Fingerprint != fp1 {
		t.Fatalf("the record moved to the failed certificate: %+v", rec)
	}
}

func TestWhenTheGrantExpiresTheListenerIsWithdrawn(t *testing.T) {
	r := newRig(t)
	r.grant("dot", time.Hour)
	r.promote([]string{dotName}, r.now.Add(60*24*time.Hour))
	s := r.spec()
	if _, err := r.converge(s); err != nil {
		t.Fatal(err)
	}
	restartsBefore, checksBefore := r.restarts, r.checks
	r.now = r.now.Add(2 * time.Hour) // the grant is past its expiry
	_, err := r.converge(s)
	if err == nil {
		t.Fatal("converge reported success with an expired grant")
	}
	if r.exists(DropIn) || r.exists(CertDir) || r.restarts != restartsBefore+1 {
		t.Fatalf("not withdrawn: dropin=%v dir=%v restarts=%d", r.exists(DropIn), r.exists(CertDir), r.restarts)
	}
	if st := r.status(); st.State != "withdrawn" || st.Authorized {
		t.Fatalf("status: %+v", st)
	}
	if r.checks != checksBefore {
		t.Fatal("withdrawal ran an unneeded check")
	}
}

func TestWhenTheCertificateExpiresTheListenerIsWithdrawn(t *testing.T) {
	r2 := newRig(t)
	r2.grant("dot", 29*24*time.Hour) // a test grant lasts at most 30 days
	r2.promote([]string{dotName}, r2.now.Add(10*24*time.Hour))
	s := r2.spec()
	if _, err := r2.converge(s); err != nil {
		t.Fatal(err)
	}
	r2.now = r2.now.Add(11 * 24 * time.Hour)
	if _, err := r2.converge(s); err == nil {
		t.Fatal("an expired certificate kept serving")
	}
	if r2.exists(DropIn) || r2.exists(CertDir) {
		t.Fatal("the expired certificate was left in service")
	}
	if st := r2.status(); st.State != "withdrawn" {
		t.Fatalf("status: %+v", st)
	}
}

func TestExpiryWarningsAreReported(t *testing.T) {
	for days, want := range map[int]string{60: "ready", 10: "warning", 3: "critical"} {
		r := newRig(t)
		r.grant("dot", time.Hour)
		r.promote([]string{dotName}, r.now.Add(time.Duration(days)*24*time.Hour+time.Hour))
		if _, err := r.converge(r.spec()); err != nil {
			t.Fatal(err)
		}
		if st := r.status(); st.State != want || st.Cert == nil || st.Cert.DaysLeft != days {
			t.Fatalf("%d days: %+v", days, st)
		}
	}
}

func TestDisablingRemovesOnlyWhatIsOurs(t *testing.T) {
	r := newRig(t)
	r.grant("dot", time.Hour)
	r.promote([]string{dotName}, r.now.Add(60*24*time.Hour))
	if _, err := r.converge(r.spec()); err != nil {
		t.Fatal(err)
	}
	off, _ := r.role.Decode([]byte(`{"enabled":false}`))
	if _, err := r.converge(off); err != nil {
		t.Fatal(err)
	}
	if r.exists(DropIn) || r.exists(CertDir) {
		t.Fatal("not removed")
	}
	n := r.restarts
	if _, err := r.converge(off); err != nil || r.restarts != n {
		t.Fatalf("a second disable restarted Unbound or failed: %v", err)
	}
}

func TestAFileThatIsNotOursIsNeverOverwrittenOrRemoved(t *testing.T) {
	r := newRig(t)
	p := filepath.Join(r.root, DropIn)
	if err := os.WriteFile(p, []byte("server:\n    # the operator's own\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.grant("dot", time.Hour)
	r.promote([]string{dotName}, r.now.Add(60*24*time.Hour))
	for _, s := range []any{r.spec(), &Spec{Enabled: false}} {
		if _, err := r.converge(s); err == nil {
			t.Fatal("touched a foreign file")
		}
	}
	if b, _ := os.ReadFile(p); !strings.Contains(string(b), "the operator's own") || r.restarts != 0 {
		t.Fatal("the foreign file changed or Unbound was restarted")
	}
}

func TestNeedsAnInstalledManagedUnbound(t *testing.T) {
	r := newRig(t)
	_ = os.Remove(filepath.Join(r.root, MainFrag))
	r.grant("dot", time.Hour)
	r.promote([]string{dotName}, r.now.Add(60*24*time.Hour))
	if _, err := r.converge(r.spec()); err == nil || r.exists(DropIn) {
		t.Fatalf("enabled DoT without a managed Unbound: %v", err)
	}
}

// No code path of this package may skip verification.
func TestNoInsecureVerificationAnywhere(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, _ := os.ReadFile(f)
		for _, bad := range []string{"InsecureSkipVerify", "VerifyPeerCertificate", "tls-upstream", "do-not-query", "x509.NewCertPool"} {
			if strings.Contains(string(b), bad) {
				t.Fatalf("%s mentions %s", f, bad)
			}
		}
	}
	// and the real strict probe is what production uses
	if (Env{}).Handshake != nil {
		t.Fatal("a default handshake hook")
	}
}

func TestPlainDNSPortIsNeverMentionedInTheDropIn(t *testing.T) {
	d := Generate(CertDir+"/gen-x", []string{"127.0.0.1"})
	if strings.Contains(d, "5335") || strings.Contains(d, "port: 53\n") {
		t.Fatal(d)
	}
}

// reissue makes the same CA again from its (changed) certificate fields.
func reissue(t *testing.T, c *ca) *ca {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, c.cert, c.cert, &c.key.PublicKey, c.key)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := x509.ParseCertificate(der)
	p := x509.NewCertPool()
	p.AddCert(n)
	return &ca{n, c.key, p}
}
