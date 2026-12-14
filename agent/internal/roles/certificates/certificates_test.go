package certificates

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"adguard-admin/agent/internal/certstore"
	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/dohgw"
	"adguard-admin/agent/internal/roles"
)

const name = "dns-test.example.test"

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newCA(t *testing.T) *ca {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, NotBefore: time.Now().Add(-72 * time.Hour),
		NotAfter: time.Now().Add(1000 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	c, _ := x509.ParseCertificate(der)
	p := x509.NewCertPool()
	p.AddCert(c)
	return &ca{c, k, p}
}

func (a *ca) issue(t *testing.T, names []string, nb, na time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: names[0]}, DNSNames: names, NotBefore: nb, NotAfter: na,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, a.cert, &k.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
}

// fakeGateway implements the control socket's two requests the way the real gateway answers.
type fakeGateway struct {
	mu     sync.Mutex
	fp     string // what it serves ("" = nothing loaded)
	pushes int
	refuse string // when set, every push is refused with this reason
	srv    *http.Server
	path   string
	ca     *ca
}

func newFakeGateway(t *testing.T, a *ca) *fakeGateway {
	t.Helper()
	dir, _ := os.MkdirTemp("", "gwfake")
	t.Cleanup(func() { os.RemoveAll(dir) })
	g := &fakeGateway{path: filepath.Join(dir, "c.sock"), ca: a}
	l, err := net.Listen("unix", g.path)
	if err != nil {
		t.Fatal(err)
	}
	g.srv = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		defer g.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(dohgw.CertState{Loaded: g.fp != "", Fingerprint: g.fp})
			return
		}
		var req dohgw.PushRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if g.refuse != "" {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(dohgw.PushResponse{Reason: g.refuse})
			return
		}
		_, info, reason, err := certstore.Validate([]byte(req.CertificatePEM), []byte(req.PrivateKeyPEM), certstore.Policy{Name: name, Roots: a.pool, MinRemaining: time.Second})
		if err != nil {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(dohgw.PushResponse{Reason: reason})
			return
		}
		g.fp = info.Fingerprint
		g.pushes++
		_ = json.NewEncoder(w).Encode(dohgw.PushResponse{OK: true, Fingerprint: info.Fingerprint})
	})}
	go func() { _ = g.srv.Serve(l) }()
	t.Cleanup(func() { g.srv.Close() })
	return g
}

func (g *fakeGateway) state() (string, int) { g.mu.Lock(); defer g.mu.Unlock(); return g.fp, g.pushes }
func (g *fakeGateway) restart()             { g.mu.Lock(); g.fp = ""; g.mu.Unlock() }

type rig struct {
	t    *testing.T
	ca   *ca
	role *Role
	gw   *fakeGateway
	src  certstore.Source
	logs *bytes.Buffer
	spec *Spec
	mu   sync.Mutex
}

type lockedBuf struct {
	mu sync.Mutex
	b  *bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func newRig(t *testing.T) *rig {
	t.Helper()
	Available = true
	t.Cleanup(func() { Available = false })
	a := newCA(t)
	dir := t.TempDir()
	src := certstore.Source{CertPath: filepath.Join(dir, "fullchain.pem"), KeyPath: filepath.Join(dir, "privkey.pem")}
	c, k := a.issue(t, []string{name}, time.Now().Add(-time.Hour), time.Now().Add(60*24*time.Hour))
	_ = os.WriteFile(src.CertPath, c, 0o644)
	_ = os.WriteFile(src.KeyPath, k, 0o600)
	logs := &bytes.Buffer{}
	r := New(config.Dirs{Config: filepath.Join(dir, "cfg"), State: filepath.Join(dir, "state")}, log.New(&lockedBuf{b: logs}, "", 0))
	r.setRoots(a.pool)
	g := newFakeGateway(t, a)
	rg := &rig{t: t, ca: a, role: r, gw: g, src: src, logs: logs}
	raw := fmt.Sprintf(`{"tls_name":%q,"source_cert":%q,"source_key":%q,"gateway_socket":%q}`, name, src.CertPath, src.KeyPath, g.path)
	s, err := r.Decode([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	rg.spec = s.(*Spec)
	return rg
}

func (g *rig) converge() error {
	_, err := g.role.Converge(context.Background(), g.spec, "", func(string, string) {})
	return err
}

func (g *rig) deploy(names []string, nb, na time.Time) {
	c, k := g.ca.issue(g.t, names, nb, na)
	_ = os.WriteFile(g.src.CertPath, c, 0o644)
	_ = os.WriteFile(g.src.KeyPath, k, 0o600)
}

func (g *rig) report() certstore.Report {
	b, _ := g.role.Status(context.Background(), nil, toCommon())
	return b.(map[string]any)["certificate"].(certstore.Report)
}

func (g *rig) liveFP() string { gen, _ := g.role.y.Live(); return gen.Info.Fingerprint }

func sum(path string) string {
	b, _ := os.ReadFile(path)
	h := sha256.Sum256(b)
	return fmt.Sprintf("%x", h)
}

func TestTheRoleIsLockedInProductionBuilds(t *testing.T) {
	r := New(config.Dirs{State: t.TempDir()}, nil)
	if Available {
		t.Fatal("the production lock must be closed by default")
	}
	if _, err := r.Decode([]byte(`{"tls_name":"dns-test.example.test"}`)); err == nil || !strings.Contains(err.Error(), "not available") {
		t.Fatalf("%v", err)
	}
	if _, err := r.Decode([]byte(`{"enabled":false}`)); err != nil {
		t.Fatalf("a disabled spec must decode: %v", err)
	}
	if _, err := os.Stat(r.StoreDir()); err == nil {
		t.Fatal("a locked role created the certificate store")
	}
	if b, _ := r.Status(context.Background(), nil, toCommon()); b.(map[string]any)["available"] != false {
		t.Fatal("status says the role is available")
	}
}

func TestDecodeValidation(t *testing.T) {
	Available = true
	defer func() { Available = false }()
	r := New(config.Dirs{State: t.TempDir()}, nil)
	for label, tc := range map[string]struct{ spec, want string }{
		"unknown field":        {`{"tls_name":"dns-test.example.test","x":1}`, "unknown field"},
		"no name":              {`{}`, "tls_name"},
		"ip name":              {`{"tls_name":"192.0.2.1"}`, "tls_name"},
		"relative source":      {`{"tls_name":"dns-test.example.test","source_cert":"c.pem"}`, "absolute"},
		"dotdot source":        {`{"tls_name":"dns-test.example.test","source_key":"/etc/../etc/k.pem"}`, "clean"},
		"same file":            {`{"tls_name":"dns-test.example.test","source_cert":"/x/a.pem","source_key":"/x/a.pem"}`, "differ"},
		"warn <= critical":     {`{"tls_name":"dns-test.example.test","warn_days":5,"critical_days":5}`, "warn_days"},
		"interval too fast":    {`{"tls_name":"dns-test.example.test","interval_s":1}`, "interval_s"},
		"interval too slow":    {`{"tls_name":"dns-test.example.test","interval_s":99999}`, "interval_s"},
		"absurd min remaining": {`{"tls_name":"dns-test.example.test","min_remaining_hours":100000}`, "min_remaining"},
	} {
		if _, err := r.Decode([]byte(tc.spec)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: %v, want %q", label, err, tc.want)
		}
	}
	got, err := r.Decode([]byte(`{"tls_name":"dns-test.example.test"}`))
	s := got.(*Spec)
	if err != nil || s.SourceCert != DefaultSourceCert || s.SourceKey != DefaultSourceKey || s.WarnDays != 14 || s.CriticalDays != 5 || s.IntervalS != 60 {
		t.Fatalf("defaults: %+v %v", s, err)
	}
}

func TestFirstConvergePromotesAndPublishesAndNeverTouchesTheReceiversFiles(t *testing.T) {
	g := newRig(t)
	certHash, keyHash := sum(g.src.CertPath), sum(g.src.KeyPath)
	if err := g.converge(); err != nil {
		t.Fatal(err)
	}
	defer g.role.Stop()
	fp, pushes := g.gw.state()
	if fp != g.liveFP() || pushes != 1 {
		t.Fatalf("gateway serves %s after %d pushes, live is %s", fp, pushes, g.liveFP())
	}
	if sum(g.src.CertPath) != certHash || sum(g.src.KeyPath) != keyHash {
		t.Fatal("the receiver's files were changed")
	}
	if fi, _ := os.Stat(g.src.KeyPath); fi.Mode().Perm() != 0o600 {
		t.Fatal("the receiver's key mode changed")
	}
	if fi, err := os.Stat(g.role.StoreDir()); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("store mode: %v %v", fi, err)
	}
	if rep := g.report(); rep.State != certstore.StateOK || rep.Generations != 1 {
		t.Fatalf("%+v", rep)
	}
}

func TestConvergeFailsWithoutAnyValidCertificateAndStartsNothing(t *testing.T) {
	g := newRig(t)
	_ = os.WriteFile(g.src.CertPath, []byte("junk"), 0o644)
	err := g.converge()
	if err == nil || !strings.Contains(err.Error(), "no valid service certificate") || !strings.Contains(err.Error(), certstore.ReasonNotPEM) {
		t.Fatalf("%v", err)
	}
	if g.role.cancel != nil {
		t.Fatal("a renewal loop was started without a certificate")
	}
	if _, pushes := g.gw.state(); pushes != 0 {
		t.Fatal("something was pushed")
	}
}

func TestRenewalIsPublishedWithoutARestartAndABadOneChangesNothing(t *testing.T) {
	g := newRig(t)
	if err := g.converge(); err != nil {
		t.Fatal(err)
	}
	defer g.role.Stop()
	first := g.liveFP()
	ctx := context.Background()
	// Bad renewals: wrong name, expired, mismatched key. The gateway and the live generation are untouched.
	now := time.Now()
	g.deploy([]string{"other.example.test"}, now.Add(-time.Hour), now.Add(48*time.Hour))
	g.role.Tick(ctx)
	g.deploy([]string{name}, now.Add(-72*time.Hour), now.Add(-time.Hour))
	g.role.Tick(ctx)
	c, _ := g.ca.issue(t, []string{name}, now.Add(-time.Hour), now.Add(48*time.Hour))
	_, k2 := g.ca.issue(t, []string{name}, now.Add(-time.Hour), now.Add(48*time.Hour))
	_ = os.WriteFile(g.src.CertPath, c, 0o644)
	_ = os.WriteFile(g.src.KeyPath, k2, 0o600)
	g.role.Tick(ctx)
	if fp, pushes := g.gw.state(); fp != first || pushes != 1 || g.liveFP() != first {
		t.Fatalf("a bad renewal reached the gateway or the store: %s %d", fp, pushes)
	}
	rep := g.report()
	if rep.Failure == nil || rep.Failure.Reason != certstore.ReasonKeyMismatch || rep.Fingerprint != first {
		t.Fatalf("%+v", rep)
	}
	// A good renewal is validated, stored and pushed; the failure record clears.
	g.deploy([]string{name}, now.Add(-time.Minute), now.Add(90*24*time.Hour))
	g.role.Tick(ctx)
	fp, pushes := g.gw.state()
	if fp == first || fp != g.liveFP() || pushes != 2 {
		t.Fatalf("the renewal is not serving: %s pushes %d", fp[:8], pushes)
	}
	if rep := g.report(); rep.Failure != nil || rep.Generations != 2 {
		t.Fatalf("%+v", rep)
	}
	if !strings.Contains(g.logs.String(), "refused") || !strings.Contains(g.logs.String(), "renewed certificate") {
		t.Fatalf("log:\n%s", g.logs)
	}
}

func TestAGatewayThatRestartedIsGivenTheLiveCertificateAgain(t *testing.T) {
	g := newRig(t)
	if err := g.converge(); err != nil {
		t.Fatal(err)
	}
	defer g.role.Stop()
	g.gw.restart() // the unit restarted and loaded nothing (or something older)
	g.role.Tick(context.Background())
	if fp, pushes := g.gw.state(); fp != g.liveFP() || pushes != 2 {
		t.Fatalf("%s %d", fp, pushes)
	}
}

func TestAnUnreachableOrRefusingGatewayDoesNotBlockCustodyAndIsRetried(t *testing.T) {
	g := newRig(t)
	g.gw.srv.Close() // the unit is stopped
	if err := g.converge(); err != nil {
		t.Fatalf("an unreachable gateway must not fail custody: %v", err)
	}
	defer g.role.Stop()
	if g.role.pub.Result != "gateway_unreachable" {
		t.Fatalf("%+v", g.role.pub)
	}
	// A renewal while the gateway is down is still stored.
	g.deploy([]string{name}, time.Now().Add(-time.Minute), time.Now().Add(90*24*time.Hour))
	g.role.Tick(context.Background())
	if rep := g.report(); rep.Generations != 2 {
		t.Fatalf("%+v", rep)
	}
	// A reachable gateway that refuses: recorded with its reason, retried next cycle.
	g2 := newRig(t)
	g2.gw.refuse = "name_mismatch"
	if err := g2.converge(); err != nil {
		t.Fatal(err)
	}
	defer g2.role.Stop()
	if g2.role.pub.Result != "refused:name_mismatch" || g2.role.pub.GatewayOK {
		t.Fatalf("%+v", g2.role.pub)
	}
	g2.gw.mu.Lock()
	g2.gw.refuse = ""
	g2.gw.mu.Unlock()
	g2.role.Tick(context.Background())
	if g2.role.pub.Result != "pushed" || !g2.role.pub.GatewayOK {
		t.Fatalf("%+v", g2.role.pub)
	}
}

func TestTheLastKnownGoodSurvivesAnAgentRestartAndAVanishedSource(t *testing.T) {
	g := newRig(t)
	if err := g.converge(); err != nil {
		t.Fatal(err)
	}
	first := g.liveFP()
	g.role.Stop()
	_ = os.Remove(g.src.CertPath)
	_ = os.Remove(g.src.KeyPath)
	r2 := New(g.role.Dirs, log.New(&lockedBuf{b: &bytes.Buffer{}}, "", 0))
	r2.setRoots(g.ca.pool)
	if _, err := r2.Converge(context.Background(), g.spec, "", func(string, string) {}); err != nil {
		t.Fatalf("a restarted agent must keep serving the last known good: %v", err)
	}
	defer r2.Stop()
	gen, err := r2.y.Live()
	if err != nil || gen.Info.Fingerprint != first {
		t.Fatalf("%v %v", gen, err)
	}
	// The new source later reappears with a good certificate and is picked up.
	g.deploy([]string{name}, time.Now().Add(-time.Minute), time.Now().Add(90*24*time.Hour))
	r2.Tick(context.Background())
	if gen, _ := r2.y.Live(); gen.Info.Fingerprint == first {
		t.Fatal("the renewal was not picked up")
	}
}

func TestTheLoopRunsAndStopsWithTheSpec(t *testing.T) {
	g := newRig(t)
	g.role.Interval = 30 * time.Millisecond
	if err := g.converge(); err != nil {
		t.Fatal(err)
	}
	g.deploy([]string{name}, time.Now().Add(-time.Minute), time.Now().Add(90*24*time.Hour))
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, pushes := g.gw.state(); pushes >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if fp, pushes := g.gw.state(); pushes < 2 || fp != g.liveFP() {
		t.Fatalf("the loop did not publish a renewal: %d", pushes)
	}
	// Disabling stops the loop and keeps the store (the last known good).
	if _, err := g.role.Converge(context.Background(), &Spec{Enabled: false}, "", func(string, string) {}); err != nil {
		t.Fatal(err)
	}
	if g.role.cancel != nil {
		t.Fatal("the loop survived disabling")
	}
	before := g.report().Generations
	g.deploy([]string{name}, time.Now().Add(-time.Second), time.Now().Add(120*24*time.Hour))
	time.Sleep(150 * time.Millisecond)
	if g.report().Generations != before {
		t.Fatal("a stopped loop kept promoting")
	}
	if _, err := os.Stat(g.role.StoreDir()); err != nil {
		t.Fatal("disabling removed the last known good store")
	}
}

func TestExpiryIsAlertedOncePerLevel(t *testing.T) {
	g := newRig(t)
	g.deploy([]string{name}, time.Now().Add(-time.Hour), time.Now().Add(4*24*time.Hour)) // critical (< 5 days)
	if err := g.converge(); err != nil {
		t.Fatal(err)
	}
	defer g.role.Stop()
	for i := 0; i < 3; i++ {
		g.role.Tick(context.Background())
	}
	if n := strings.Count(g.logs.String(), "expiry: critical"); n != 1 {
		t.Fatalf("critical alert logged %d times:\n%s", n, g.logs)
	}
	if rep := g.report(); rep.State != certstore.StateCritical || rep.DaysLeft != 3 {
		t.Fatalf("%+v", rep)
	}
}

func TestStatusAndLogsHoldNoKeyMaterial(t *testing.T) {
	g := newRig(t)
	if err := g.converge(); err != nil {
		t.Fatal(err)
	}
	defer g.role.Stop()
	g.deploy([]string{"other.example.test"}, time.Now().Add(-time.Hour), time.Now().Add(48*time.Hour))
	g.role.Tick(context.Background())
	b, _ := g.role.Status(context.Background(), nil, toCommon())
	raw, _ := json.Marshal(b)
	keyPEM, _ := os.ReadFile(g.src.KeyPath)
	for _, hay := range []string{string(raw), g.logs.String()} {
		for _, bad := range []string{"PRIVATE", "BEGIN", string(keyPEM[28:60]), g.src.KeyPath, g.src.CertPath} {
			if strings.Contains(hay, bad) {
				t.Fatalf("leaked %q in %s", bad, hay)
			}
		}
	}
}

func toCommon() roles.Common { return roles.Common{} }
