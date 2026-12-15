//go:build realadguard

package adguard

// Integration tests against REAL, pinned AdGuard Home releases (R6.2.2). They start the upstream
// binary, let the agent's own policy code edit its configuration, restart it for real, read back
// what AdGuard Home persisted and ask it real DNS questions. They need AGH_BIN_CURRENT (schema 35)
// and AGH_BIN_LEGACY (schema 33) and run in the dedicated CI job; they are not part of go test ./...

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"adguard-admin/agent/internal/aghreal"
	"adguard-admin/agent/internal/aghyaml"
	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/roles"
	"adguard-admin/agent/internal/services"

	"gopkg.in/yaml.v3"
)

func realRole() *Role {
	r := New(services.Host{R: &execx.Fake{}})
	r.WaitTimeout = 40 * time.Second
	r.Sleep = time.Sleep
	return r
}

func noReport(string, string) {}

var _ roles.Reporter = noReport

// converge runs the production DoH policy code with the real process as stop/start.
func converge(t *testing.T, i *aghreal.Instance) error {
	t.Helper()
	r := realRole()
	return r.ensureDoHPolicy(context.Background(), i.YAML, noReport, i.Stop, i.Start,
		func(ctx context.Context) error { return r.waitWeb(ctx, i.WebBase()) })
}

func mustYAML(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := yaml.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func dig(m map[string]any, path ...string) any {
	var cur any = m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[p]
	}
	return cur
}

func dohQuery(t *testing.T, base, method string) aghreal.Answer {
	t.Helper()
	q := aghreal.Query(0x4242, aghreal.RewriteName)
	var resp *http.Response
	var err error
	c := &http.Client{Timeout: 10 * time.Second}
	if method == "GET" {
		resp, err = c.Get(base + "/dns-query?dns=" + base64.RawURLEncoding.EncodeToString(q))
	} else {
		resp, err = c.Post(base+"/dns-query", "application/dns-message", bytes.NewReader(q))
	}
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("%s /dns-query: HTTP %d %q", method, resp.StatusCode, body)
	}
	a, err := aghreal.ParseAnswer(body)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func dohStatus(base, method string) int {
	q := aghreal.Query(1, aghreal.RewriteName)
	c := &http.Client{Timeout: 10 * time.Second}
	var resp *http.Response
	var err error
	if method == "GET" {
		resp, err = c.Get(base + "/dns-query?dns=" + base64.RawURLEncoding.EncodeToString(q))
	} else {
		resp, err = c.Post(base+"/dns-query", "application/dns-message", bytes.NewReader(q))
	}
	if err != nil {
		return 0
	}
	resp.Body.Close()
	return resp.StatusCode
}

// preserved lists the settings that must survive a policy edit and a real restart untouched.
func preserved(t *testing.T, raw []byte) map[string]any {
	m := mustYAML(t, raw)
	return map[string]any{
		"users":         dig(m, "users"),
		"http.address":  dig(m, "http", "address"),
		"dns.port":      dig(m, "dns", "port"),
		"dns.upstream":  dig(m, "dns", "upstream_dns"),
		"dns.bootstrap": dig(m, "dns", "bootstrap_dns"),
		"dns.dnssec":    dig(m, "dns", "enable_dnssec"),
		"dns.bind":      dig(m, "dns", "bind_hosts"),
		"rewrites":      dig(m, "filtering", "rewrites"),
	}
}

func samePreserved(t *testing.T, before, after map[string]any) {
	t.Helper()
	for k, v := range before {
		if fmt.Sprint(v) != fmt.Sprint(after[k]) {
			t.Fatalf("%s changed: %v -> %v", k, v, after[k])
		}
	}
	if before["dns.dnssec"] != true {
		t.Fatalf("fixture lost DNSSEC: %v", before["dns.dnssec"])
	}
}

type flavour struct {
	name, env     string
	schema        int
	wantSetting   string
	wantRoutesKey bool
}

var flavours = []flavour{
	{"v1.0.2 schema 35", "AGH_BIN_CURRENT", 35, aghyaml.SettingHTTP, true},
	{"v0.107.73 schema 33", "AGH_BIN_LEGACY", 33, aghyaml.SettingLegacy, false},
}

func TestRealPolicyOnFreshConfigRestartAndPersistence(t *testing.T) {
	for _, f := range flavours {
		t.Run(f.name, func(t *testing.T) {
			i := aghreal.New(t, aghreal.Binary(t, f.env), f.schema, "")
			i.BringUp(true)
			before := i.Read()
			p0, err := aghyaml.ReadDoHPolicy(before)
			if err != nil || p0.SchemaVersion != f.schema || p0.AllowUnencryptedDoH {
				t.Fatalf("fresh config: %+v %v", p0, err)
			}
			// Without the policy the real server refuses plain DoH.
			if s := dohStatus(i.WebBase(), "POST"); s == 200 {
				t.Fatal("plain DoH answered before the policy was applied")
			}
			if err := converge(t, i); err != nil {
				t.Fatal(err)
			}
			if i.Stops != 1 || i.Starts != 1 {
				t.Fatalf("one policy edit must be one restart, got %d stop(s) %d start(s)", i.Stops, i.Starts)
			}
			after := i.Read()
			p, err := aghyaml.ReadDoHPolicy(after)
			if err != nil || !p.AllowUnencryptedDoH || p.Setting != f.wantSetting || p.SchemaVersion != f.schema || len(p.Problems()) != 0 {
				t.Fatalf("after: %+v %v", p, err)
			}
			m := mustYAML(t, after)
			if f.wantRoutesKey {
				if dig(m, "tls", "allow_unencrypted_doh") != nil {
					t.Fatal("the removed key was written at schema 35")
				}
				if r, _ := dig(m, "http", "doh", "routes").([]any); len(r) != 4 {
					t.Fatalf("doh routes lost: %v", dig(m, "http", "doh", "routes"))
				}
			} else if dig(m, "http", "doh") != nil && dig(m, "http", "doh", "insecure_enabled") != nil {
				t.Fatal("the schema 34 key was written at schema 33")
			}
			samePreserved(t, preserved(t, before), preserved(t, after))
			// A real loopback DoH query, GET and POST, with the right answer.
			for _, method := range []string{"GET", "POST"} {
				aghreal.WantRewrite(t, dohQuery(t, i.WebBase(), method), method+" loopback DoH")
			}
			// Idempotent: a second converge changes nothing and restarts nothing.
			stat, _ := os.Stat(i.YAML)
			if err := converge(t, i); err != nil {
				t.Fatal(err)
			}
			if i.Stops != 1 || i.Starts != 1 {
				t.Fatalf("a repeated converge restarted AdGuard Home (%d/%d)", i.Stops, i.Starts)
			}
			if st2, _ := os.Stat(i.YAML); !st2.ModTime().Equal(stat.ModTime()) {
				t.Fatal("a repeated converge rewrote the file")
			}
			// Persistence across another real restart.
			_ = i.Stop(context.Background())
			if err := i.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			if err := i.Wait(context.Background()); err != nil {
				t.Fatal(err)
			}
			p2, _ := aghyaml.ReadDoHPolicy(i.Read())
			if !p2.AllowUnencryptedDoH {
				t.Fatalf("the policy did not persist: %+v", p2)
			}
			aghreal.WantRewrite(t, dohQuery(t, i.WebBase(), "POST"), "after restart")
		})
	}
}

// AGH rewrites the file with its own schema when it starts: an older configuration is migrated and the
// DoH switch must come out the other side still on.
func TestRealMigrationKeepsTheSwitchWhenAdGuardUpgradesTheSchema(t *testing.T) {
	// Old schema, switch already on (written by an older agent), new binary: AdGuard Home migrates.
	i := aghreal.New(t, aghreal.Binary(t, "AGH_BIN_CURRENT"), 33, "  allow_unencrypted_doh: true\n")
	p0, _ := aghyaml.ReadDoHPolicy(i.Read())
	if p0.SchemaVersion != 33 || !p0.AllowUnencryptedDoH || p0.Setting != aghyaml.SettingLegacy {
		t.Fatalf("fixture: %+v", p0)
	}
	i.BringUp(true)
	p1, _ := aghyaml.ReadDoHPolicy(i.Read())
	if p1.SchemaVersion != 35 || !p1.AllowUnencryptedDoH || p1.Setting != aghyaml.SettingHTTP || len(p1.Problems()) != 0 {
		t.Fatalf("after the real migration: %+v", p1)
	}
	if dig(mustYAML(t, i.Read()), "tls", "allow_unencrypted_doh") != nil {
		t.Fatal("the migrated file still carries the removed key")
	}
	if err := converge(t, i); err != nil {
		t.Fatal(err)
	}
	if i.Stops != 0 || i.Starts != 0 {
		t.Fatalf("a migrated, compliant configuration was restarted (%d/%d)", i.Stops, i.Starts)
	}
	aghreal.WantRewrite(t, dohQuery(t, i.WebBase(), "GET"), "migrated")

	// Old schema, switch off, new binary: the agent edits the OLD layout, AdGuard Home migrates it on the
	// restart, and the verification accepts the migrated file.
	j := aghreal.New(t, aghreal.Binary(t, "AGH_BIN_CURRENT"), 33, "")
	if err := converge(t, j); err != nil {
		// not started yet: the converge must still cope, because stop is a no-op on a stopped process
		t.Fatal(err)
	}
	p2, _ := aghyaml.ReadDoHPolicy(j.Read())
	if p2.SchemaVersion != 35 || !p2.AllowUnencryptedDoH || p2.Setting != aghyaml.SettingHTTP {
		t.Fatalf("legacy-schema file converged under the new binary: %+v", p2)
	}
	aghreal.WantRewrite(t, dohQuery(t, j.WebBase(), "POST"), "migrated by converge")
}

// The live failure of 15 Dec 2026 reproduced with the real binary: the removed key is written, AdGuard
// Home drops it on restart, the verification fails and the previous file is restored.
func TestRealRollbackWhenTheServerDropsTheSetting(t *testing.T) {
	i := aghreal.New(t, aghreal.Binary(t, "AGH_BIN_CURRENT"), 35, "")
	i.BringUp(true)
	before := i.Read()
	r := realRole()
	err := r.ensureYAMLPolicy(context.Background(), i.YAML, noReport, i.Stop, i.Start,
		func(ctx context.Context) error { return r.waitWeb(ctx, i.WebBase()) }, yamlEdit{
			message:  "the R6.2.1 behaviour (writes the removed key)",
			precheck: func([]byte) error { return nil },
			apply: func(raw []byte) ([]byte, bool, error) {
				if !bytes.Contains(raw, []byte("  port_https: 0\n")) {
					return nil, false, fmt.Errorf("fixture: no tls.port_https line to anchor on")
				}
				return bytes.Replace(raw, []byte("  port_https: 0\n"), []byte("  port_https: 0\n  allow_unencrypted_doh: true\n"), 1), true, nil
			},
			verify: func(after []byte) error {
				if dig(mustYAML(t, after), "tls", "allow_unencrypted_doh") != true {
					return fmt.Errorf("AdGuardHome.yaml does not carry the DoH policy after the restart")
				}
				return nil
			},
		})
	if err == nil || !strings.Contains(err.Error(), "previous AdGuardHome.yaml was restored") || !strings.Contains(err.Error(), "does not carry the DoH policy after the restart") {
		t.Fatalf("want a verification failure and a rollback, got %v", err)
	}
	if !i.Running() {
		t.Fatal("AdGuard Home is not running after the rollback")
	}
	if i.Stops != 2 || i.Starts != 2 {
		t.Fatalf("an applied-then-restored edit is two restarts, got %d/%d", i.Stops, i.Starts)
	}
	if err := i.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	samePreserved(t, preserved(t, before), preserved(t, i.Read()))
	p, _ := aghyaml.ReadDoHPolicy(i.Read())
	if p.AllowUnencryptedDoH {
		t.Fatal("the rolled-back configuration still has the switch on")
	}
	if b, err := os.ReadFile(i.YAML + ".pre-doh-policy"); err != nil || !bytes.Equal(b, before) {
		t.Fatalf("the backup is not the previous file: %v", err)
	}
}

func TestRealUnsupportedAndMalformedConfigsAreRefusedWithoutARestart(t *testing.T) {
	cur := aghreal.Binary(t, "AGH_BIN_CURRENT")
	for name, mutate := range map[string]func(string) string{
		"newer unknown schema": func(s string) string { return strings.Replace(s, "schema_version: 35", "schema_version: 99", 1) },
		"schema too old":       func(s string) string { return strings.Replace(s, "schema_version: 35", "schema_version: 7", 1) },
		"schema missing":       func(s string) string { return strings.Replace(s, "schema_version: 35", "", 1) },
		"not yaml":             func(string) string { return "http: [unclosed\n  -: :\n" },
	} {
		t.Run(name, func(t *testing.T) {
			i := aghreal.New(t, cur, 35, "")
			i.BringUp(true)
			raw := mutate(string(i.Read()))
			if err := os.WriteFile(i.YAML, []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			err := converge(t, i)
			if err == nil {
				t.Fatal("an unsupported configuration was accepted")
			}
			if i.Stops != 0 || i.Starts != 0 {
				t.Fatalf("a refused configuration must not touch the running server, got %d/%d restarts", i.Stops, i.Starts)
			}
			if b, _ := os.ReadFile(i.YAML); string(b) != raw {
				t.Fatal("a refused configuration was modified")
			}
			if !i.Running() {
				t.Fatal("the server stopped")
			}
		})
	}
}

func TestRealNativeHTTPSPortIsStillRefused(t *testing.T) {
	i := aghreal.New(t, aghreal.Binary(t, "AGH_BIN_CURRENT"), 35, "  port_https: 8443\n")
	i.BringUp(false)
	_ = i.Stop(context.Background())
	_ = i.Start(context.Background())
	_ = i.Wait(context.Background())
	i.Starts, i.Stops = 0, 0
	if p, _ := aghyaml.ReadDoHPolicy(i.Read()); p.PortHTTPS == 0 {
		t.Skip("this AdGuard Home normalised port_https away")
	}
	if err := converge(t, i); err == nil || i.Stops != 0 {
		t.Fatalf("native HTTPS DoH must be refused without a restart: %v (%d stops)", err, i.Stops)
	}
}

func testCert(t *testing.T, dir, name string) *x509.CertPool {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "real test ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(12 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, ca, &key.PublicKey, caKey)
	kb, _ := x509.MarshalECPrivateKey(key)
	live := filepath.Join(dir, "live")
	if err := os.MkdirAll(live, 0o755); err != nil {
		t.Fatal(err)
	}
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...)
	if err := os.WriteFile(filepath.Join(live, "fullchain.pem"), chain, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(live, "privkey.pem"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return pool
}

func dotQuery(t *testing.T, port int, name string, pool *x509.CertPool) aghreal.Answer {
	t.Helper()
	var conn *tls.Conn
	var err error
	for n := 0; n < 20; n++ {
		conn, err = tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{ServerName: name, RootCAs: pool, MinVersion: tls.VersionTLS12})
		if err == nil {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	q := aghreal.Query(7, aghreal.RewriteName)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(append([]byte{byte(len(q) >> 8), byte(len(q))}, q...)); err != nil {
		t.Fatal(err)
	}
	var l [2]byte
	if _, err := io.ReadFull(conn, l[:]); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	a, err := aghreal.ParseAnswer(buf)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// DoT keeps working through the DoH policy edit and its restart, with the same certificate settings.
func TestRealDoTContinuityThroughTheDoHPolicy(t *testing.T) {
	for _, f := range flavours {
		t.Run(f.name, func(t *testing.T) {
			i := aghreal.New(t, aghreal.Binary(t, f.env), f.schema, "")
			i.BringUp(true)
			const host = "dns-test.example.test"
			store := filepath.Join(i.Dir, "store")
			pool := testCert(t, store, host)
			r := realRole()
			wait := func(ctx context.Context) error { return r.waitWeb(ctx, i.WebBase()) }
			tl := &TLSListeners{ServerName: host, StoreDir: store, DoTPort: i.DoTPort}
			if err := r.ensureEncryptedListeners(context.Background(), i.YAML, tl, noReport, i.Stop, i.Start, wait); err != nil {
				t.Fatal(err)
			}
			aghreal.WantRewrite(t, dotQuery(t, i.DoTPort, host, pool), "DoT before the DoH policy")
			encBefore, err := aghyaml.ReadEncrypted(i.Read())
			if err != nil {
				t.Fatal(err)
			}
			if err := r.ensureDoHPolicy(context.Background(), i.YAML, noReport, i.Stop, i.Start, wait); err != nil {
				t.Fatal(err)
			}
			aghreal.WantRewrite(t, dotQuery(t, i.DoTPort, host, pool), "DoT after the DoH policy")
			encAfter, _ := aghyaml.ReadEncrypted(i.Read())
			if fmt.Sprint(encBefore) != fmt.Sprint(encAfter) || len(encAfter.Problems(tl.settings())) != 0 {
				t.Fatalf("the encrypted listener settings changed: %+v -> %+v", encBefore, encAfter)
			}
			aghreal.WantRewrite(t, dohQuery(t, i.WebBase(), "POST"), "DoH with DoT configured")
			// Converging both again is a no-op.
			s, st := i.Starts, i.Stops
			if err := r.ensureEncryptedListeners(context.Background(), i.YAML, tl, noReport, i.Stop, i.Start, wait); err != nil {
				t.Fatal(err)
			}
			if err := r.ensureDoHPolicy(context.Background(), i.YAML, noReport, i.Stop, i.Start, wait); err != nil {
				t.Fatal(err)
			}
			if i.Starts != s || i.Stops != st {
				t.Fatal("a repeated converge restarted AdGuard Home")
			}
		})
	}
}

// policyRole runs the production policy code against a real instance under the real roles.Manager, so
// the manager's retry accounting is measured in actual AdGuard Home starts and stops.
type policyRole struct {
	r      *Role
	i      *aghreal.Instance
	legacy bool // write the removed key (the R6.2.1 behaviour) instead of the schema-aware edit
}

func (p *policyRole) Name() string                                                 { return "adguard" }
func (p *policyRole) Decode(raw []byte) (any, error)                               { return &Spec{InstallMethod: "bare_metal"}, nil }
func (p *policyRole) Fingerprint(ctx context.Context, s any) string                { return p.r.Fingerprint(ctx, s) }
func (p *policyRole) Status(_ context.Context, _ any, c roles.Common) (any, error) { return c, nil }
func (p *policyRole) Converge(ctx context.Context, _ any, _ string, report roles.Reporter) (roles.Outcome, error) {
	wait := func(ctx context.Context) error { return p.r.waitWeb(ctx, p.i.WebBase()) }
	if !p.legacy {
		return roles.Outcome{Enabled: true}, p.r.ensureDoHPolicy(ctx, p.i.YAML, report, p.i.Stop, p.i.Start, wait)
	}
	return roles.Outcome{Enabled: true}, p.r.ensureYAMLPolicy(ctx, p.i.YAML, report, p.i.Stop, p.i.Start, wait, yamlEdit{
		message: "writes the removed key", scope: ScopeDoHPolicy,
		precheck: func([]byte) error { return nil },
		apply: func(raw []byte) ([]byte, bool, error) {
			return bytes.Replace(raw, []byte("  port_https: 0\n"), []byte("  port_https: 0\n  allow_unencrypted_doh: true\n"), 1), true, nil
		},
		verify: func(after []byte) error {
			if dig(mustYAML(t0, after), "tls", "allow_unencrypted_doh") != true {
				return fmt.Errorf("AdGuardHome.yaml does not carry the DoH policy after the restart (AdGuard Home rewrote it)")
			}
			return nil
		},
	})
}

var t0 *testing.T

// The loop of 15 Dec 2026, measured: a policy AdGuard Home rewrites incompatibly is attempted once. Twenty
// more converge ticks make no restart at all; a retry, a new software version or the fixed edit each
// get exactly the attempt they should.
func TestRealDeterministicFailureCannotRestartLoopTheServer(t *testing.T) {
	t0 = t
	i := aghreal.New(t, aghreal.Binary(t, "AGH_BIN_CURRENT"), 35, "")
	i.BringUp(true)
	role := &policyRole{r: realRole(), i: i, legacy: true}
	role.r.BareDir = i.Dir
	dirs := config.Dirs{Config: t.TempDir(), State: t.TempDir()}
	m := roles.NewManager(dirs, log.New(io.Discard, "", 0), role)
	if _, err := m.Put("adguard", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	m.ConvergeNow(ctx, "adguard")
	if i.Starts != 1 || i.Stops != 1 {
		// one apply (stop+start) and one restore (stop+start) = the stop of the first and the restore's
		t.Logf("after the first attempt: %d starts, %d stops", i.Starts, i.Stops)
	}
	afterFirst := [2]int{i.Starts, i.Stops}
	if afterFirst != [2]int{2, 2} {
		t.Fatalf("one failed attempt is one apply and one restore (2 starts, 2 stops), got %v", afterFirst)
	}
	for n := 0; n < 20; n++ {
		m.ConvergeNow(ctx, "adguard")
	}
	if [2]int{i.Starts, i.Stops} != afterFirst {
		t.Fatalf("20 more ticks restarted AdGuard Home: %d starts, %d stops", i.Starts, i.Stops)
	}
	c := m.Common("adguard")
	if c.State != "error" || c.Retry == nil || c.Retry.Class != "config_rewritten" || c.Retry.Scope != ScopeDoHPolicy || !strings.Contains(c.Message, "previous AdGuardHome.yaml was restored") {
		t.Fatalf("%+v %+v", c, c.Retry)
	}
	if !i.Running() {
		t.Fatal("the healthy server was left stopped")
	}
	aghreal.WantRewrite(t, dnsViaPlain(t, i), "plain DNS keeps working while the policy is held")

	// An explicit retry is one more attempt, no more.
	m.Retry("adguard")
	m.ConvergeNow(ctx, "adguard")
	m.ConvergeNow(ctx, "adguard")
	if i.Starts != 4 || i.Stops != 4 {
		t.Fatalf("one explicit retry must be one attempt (4/4), got %d/%d", i.Starts, i.Stops)
	}
	if r := m.Common("adguard").Retry; r.ManualRetries != 1 || r.Attempts != 2 {
		t.Fatalf("%+v", r)
	}

	// A different AdGuard Home build (its binary changes) ends the hold; with the schema-aware edit it succeeds.
	role.legacy = false
	if err := os.WriteFile(filepath.Join(i.Dir, "AdGuardHome"), []byte("upgraded build"), 0o755); err != nil {
		t.Fatal(err)
	}
	m.ConvergeNow(ctx, "adguard")
	if c := m.Common("adguard"); c.State != "ready" || c.Retry != nil {
		t.Fatalf("%+v", c)
	}
	if i.Starts != 5 || i.Stops != 5 {
		t.Fatalf("the fixed edit is one restart (5/5), got %d/%d", i.Starts, i.Stops)
	}
	aghreal.WantRewrite(t, dohQuery(t, i.WebBase(), "POST"), "after the fix")
	m.ConvergeNow(ctx, "adguard")
	if i.Starts != 5 {
		t.Fatal("a converged configuration was restarted")
	}
}

func dnsViaPlain(t *testing.T, i *aghreal.Instance) aghreal.Answer {
	t.Helper()
	c, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", i.DNSPort))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(aghreal.Query(9, aghreal.RewriteName)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	a, err := aghreal.ParseAnswer(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	return a
}
