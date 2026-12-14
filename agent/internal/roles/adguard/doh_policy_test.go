package adguard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"adguard-admin/agent/internal/aghyaml"
	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/services"
)

const dohBase = `{"admin_username":"admin","admin_password":"uitest-Passw0rd-123"`

func unlockDoHBackend(t *testing.T) {
	t.Helper()
	DoHBackendAvailable = true
	t.Cleanup(func() { DoHBackendAvailable = false })
}

func TestDoHBackendIsRefusedByAProductionBuild(t *testing.T) {
	r := New(services.Host{R: &execx.Fake{}})
	if DoHBackendAvailable {
		t.Fatal("the production lock must be closed by default")
	}
	_, err := r.Decode([]byte(dohBase + `,"doh_backend":true}`))
	if err == nil || !strings.Contains(err.Error(), "not available") {
		t.Fatalf("%v", err)
	}
	// Without the field a spec decodes exactly as before.
	got, err := r.Decode([]byte(dohBase + `}`))
	if err != nil || got.(*Spec).DoHBackend {
		t.Fatalf("%v", err)
	}
}

func TestDoHBackendDecodeRules(t *testing.T) {
	unlockDoHBackend(t)
	r := New(services.Host{R: &execx.Fake{}})
	if got, err := r.Decode([]byte(dohBase + `,"doh_backend":true}`)); err != nil || !got.(*Spec).DoHBackend {
		t.Fatalf("host-network default must be accepted: %v", err)
	}
	for name, tc := range map[string]struct{ spec, want string }{
		"bridge network":    {dohBase + `,"doh_backend":true,"network":"bridge"}`, "host networking"},
		"admin on wildcard": {dohBase + `,"doh_backend":true,"web_bind":"0.0.0.0"}`, "loopback"},
		"admin on a vip":    {dohBase + `,"doh_backend":true,"web_bind":"192.0.2.53"}`, "loopback"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := r.Decode([]byte(tc.spec)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
	// A native install has no container network to worry about.
	if _, err := r.Decode([]byte(dohBase + `,"doh_backend":true,"install_method":"bare_metal"}`)); err != nil {
		t.Fatal(err)
	}
}

func TestCheckAdminAddress(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:3000", "[::1]:3000", "127.0.0.2:8080"} {
		if err := checkAdminAddress(ok); err != nil {
			t.Fatalf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"0.0.0.0:3000", "[::]:3000", ":3000", "192.0.2.53:3000", "[2001:db8::1]:3000", "nonsense", "dns.example.test:3000"} {
		if err := checkAdminAddress(bad); err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
}

const aghBase = `# AdGuard Home config
http:
  address: 127.0.0.1:3000
users:
  - name: admin
    password: $2a$10$hash
dns:
  bind_hosts:
    - 192.0.2.11
  port: 53
  ratelimit: 20
schema_version: 29
`

type policyRig struct {
	path     string
	stops    int
	starts   int
	failWait bool
	rewrite  bool // AdGuard rewrites the file on start (dropping the policy)
}

func (p *policyRig) run(t *testing.T) error {
	t.Helper()
	r := New(services.Host{R: &execx.Fake{}})
	stop := func(context.Context) error { p.stops++; return nil }
	start := func(context.Context) error {
		p.starts++
		if p.rewrite {
			return os.WriteFile(p.path, []byte(aghBase), 0o600)
		}
		return nil
	}
	wait := func(context.Context) error {
		if p.failWait && p.starts == 1 {
			return errors.New("AdGuard Home did not answer")
		}
		return nil
	}
	return r.ensureDoHPolicy(context.Background(), p.path, func(string, string) {}, stop, start, wait)
}

func newPolicyRig(t *testing.T, content string) *policyRig {
	t.Helper()
	p := &policyRig{path: filepath.Join(t.TempDir(), "AdGuardHome.yaml")}
	if err := os.WriteFile(p.path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPolicyIsAppliedOnceWithABackupAndNoOtherChange(t *testing.T) {
	p := newPolicyRig(t, aghBase)
	if err := p.run(t); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p.path)
	pol, _ := aghyaml.ReadDoHPolicy(raw)
	if len(pol.Problems()) != 0 {
		t.Fatalf("%v\n%s", pol.Problems(), raw)
	}
	for _, keep := range []string{"# AdGuard Home config", "$2a$10$hash", "ratelimit: 20", "192.0.2.11", "schema_version: 29"} {
		if !strings.Contains(string(raw), keep) {
			t.Fatalf("lost %q:\n%s", keep, raw)
		}
	}
	if b, err := os.ReadFile(p.path + ".pre-doh-policy"); err != nil || string(b) != aghBase {
		t.Fatal("no faithful backup of the previous file")
	}
	if fi, _ := os.Stat(p.path + ".pre-doh-policy"); fi.Mode().Perm() != 0o600 {
		t.Fatalf("the backup holds a password hash and must be 0600, is %v", fi.Mode().Perm())
	}
	if p.stops != 1 || p.starts != 1 {
		t.Fatalf("stops=%d starts=%d", p.stops, p.starts)
	}
	// Second run: nothing to do, no restart.
	if err := p.run(t); err != nil || p.stops != 1 || p.starts != 1 {
		t.Fatalf("not idempotent: %v stops=%d starts=%d", err, p.stops, p.starts)
	}
}

func TestPolicyRefusesAnExposedAdminInterfaceAndAnHTTPSPortWithoutTouchingTheFile(t *testing.T) {
	for name, content := range map[string]string{
		"admin on a wildcard": strings.Replace(aghBase, "127.0.0.1:3000", "0.0.0.0:3000", 1),
		"admin on a vip":      strings.Replace(aghBase, "127.0.0.1:3000", "192.0.2.53:3000", 1),
		"https port":          aghBase + "tls:\n  enabled: true\n  port_https: 443\n",
	} {
		t.Run(name, func(t *testing.T) {
			p := newPolicyRig(t, content)
			if err := p.run(t); err == nil {
				t.Fatal("accepted")
			}
			if raw, _ := os.ReadFile(p.path); string(raw) != content {
				t.Fatal("the file was changed")
			}
			if p.stops != 0 || p.starts != 0 {
				t.Fatal("AdGuard Home was restarted for a refused change")
			}
		})
	}
}

func TestPolicyIsRolledBackWhenAdGuardDoesNotComeBackOrDropsIt(t *testing.T) {
	p := newPolicyRig(t, aghBase)
	p.failWait = true
	err := p.run(t)
	if err == nil || !strings.Contains(err.Error(), "restored") {
		t.Fatalf("%v", err)
	}
	if raw, _ := os.ReadFile(p.path); string(raw) != aghBase {
		t.Fatalf("the previous file was not restored:\n%s", raw)
	}
	p = newPolicyRig(t, aghBase)
	p.rewrite = true
	err = p.run(t)
	if err == nil || !strings.Contains(err.Error(), "does not carry the DoH policy") {
		t.Fatalf("%v", err)
	}
}

// ---- R5: AdGuard Home's encrypted listeners ---------------------------------------------

const storeDir = "/var/lib/adguard-admin-agent/certs"

func unlockEncrypted(t *testing.T) {
	t.Helper()
	EncryptedListenersAvailable = true
	t.Cleanup(func() { EncryptedListenersAvailable = false })
}

func tlsSpec(extra string) string {
	return dohBase + `,"tls_listeners":{"server_name":"dns-test.example.test","store_dir":"` + storeDir + `"` + extra + `}}`
}

func TestEncryptedListenersAreRefusedByAProductionBuild(t *testing.T) {
	r := New(services.Host{R: &execx.Fake{}})
	if EncryptedListenersAvailable {
		t.Fatal("the production lock must be closed by default")
	}
	if _, err := r.Decode([]byte(tlsSpec(""))); err == nil || !strings.Contains(err.Error(), "not available") {
		t.Fatalf("%v", err)
	}
	// DoH backend policy and encrypted listeners are separate locks.
	unlockDoHBackend(t)
	if _, err := r.Decode([]byte(tlsSpec(""))); err == nil || !strings.Contains(err.Error(), "not available") {
		t.Fatalf("lifting the DoH backend lock lifted the listener lock: %v", err)
	}
}

func TestEncryptedListenersDecodeRules(t *testing.T) {
	unlockEncrypted(t)
	r := New(services.Host{R: &execx.Fake{}})
	got, err := r.Decode([]byte(tlsSpec("")))
	if err != nil || got.(*Spec).TLS == nil || got.(*Spec).TLS.DoTPort != 853 || got.(*Spec).TLS.DoQPort != 0 {
		t.Fatalf("%v", err)
	}
	if s := got.(*Spec).TLS.settings(); s.CertPath != storeDir+"/live/fullchain.pem" || s.KeyPath != storeDir+"/live/privkey.pem" {
		t.Fatalf("%+v", s)
	}
	for name, tc := range map[string]struct{ spec, want string }{
		"bridge":       {dohBase + `,"network":"bridge","tls_listeners":{"server_name":"dns-test.example.test","store_dir":"` + storeDir + `"}}`, "host networking"},
		"ip name":      {dohBase + `,"tls_listeners":{"server_name":"192.0.2.1","store_dir":"` + storeDir + `"}}`, "server_name"},
		"relative dir": {dohBase + `,"tls_listeners":{"server_name":"dns-test.example.test","store_dir":"certs"}}`, "store_dir"},
		"quoted dir":   {dohBase + `,"tls_listeners":{"server_name":"dns-test.example.test","store_dir":"/a\"b"}}`, "store_dir"},
		"dot on 53":    {tlsSpec(`,"dot_port":53`), "collides"},
		"doq on 443":   {tlsSpec(`,"doq_port":443`), "collides"},
		// R4: a DoQ listener anywhere but UDP 853 would never be reached through the virtual service.
		"doq on 8853":   {tlsSpec(`,"doq_port":8853`), "must be 853"},
		"dot on admin":  {tlsSpec(`,"dot_port":3000`), "collides"},
		"port too high": {tlsSpec(`,"dot_port":70000`), "out of range"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := r.Decode([]byte(tc.spec)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
	// DoQ on 853 next to DoT on 853 is the standard layout (UDP and TCP).
	if _, err := r.Decode([]byte(tlsSpec(`,"doq_port":853`))); err != nil {
		t.Fatal(err)
	}
}

func TestDockerMountsTheCertificateStoreReadOnlyOnlyWhenEncryptedListenersAreRequested(t *testing.T) {
	unlockEncrypted(t)
	r := New(services.Host{R: &execx.Fake{}})
	plain, _ := r.Decode([]byte(dohBase + `}`))
	withTLS, _ := r.Decode([]byte(tlsSpec("")))
	for _, a := range RunArgs(plain.(*Spec), "h") {
		if strings.Contains(a, storeDir) {
			t.Fatal("a plain spec mounts the certificate store")
		}
	}
	args := strings.Join(RunArgs(withTLS.(*Spec), "h"), " ")
	if !strings.Contains(args, "-v "+storeDir+":"+storeDir+":ro") {
		t.Fatalf("the store is not mounted read-only: %s", args)
	}
}

func (p *policyRig) runTLS(t *testing.T) error {
	t.Helper()
	r := New(services.Host{R: &execx.Fake{}})
	stop := func(context.Context) error { p.stops++; return nil }
	start := func(context.Context) error {
		p.starts++
		if p.rewrite {
			return os.WriteFile(p.path, []byte(aghBase), 0o600)
		}
		return nil
	}
	wait := func(context.Context) error {
		if p.failWait && p.starts == 1 {
			return errors.New("AdGuard Home did not answer")
		}
		return nil
	}
	return r.ensureEncryptedListeners(context.Background(), p.path, &TLSListeners{ServerName: "dns-test.example.test", StoreDir: storeDir, DoTPort: 853, DoQPort: 853},
		func(string, string) {}, stop, start, wait)
}

func TestEncryptedListenersAreAppliedOnceAndPointAtTheStore(t *testing.T) {
	p := newPolicyRig(t, aghBase)
	if err := p.runTLS(t); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p.path)
	st, _ := aghyaml.ReadEncrypted(raw)
	if st.CertPath != storeDir+"/live/fullchain.pem" || st.KeyPath != storeDir+"/live/privkey.pem" || st.DoTPort != 853 || st.DoQPort != 853 || !st.Enabled {
		t.Fatalf("%+v", st)
	}
	if strings.Contains(string(raw), "/etc/adguardhome/certs") {
		t.Fatal("AdGuard Home was pointed at the receiver's files")
	}
	for _, keep := range []string{"$2a$10$hash", "ratelimit: 20", "192.0.2.11"} {
		if !strings.Contains(string(raw), keep) {
			t.Fatalf("lost %q", keep)
		}
	}
	if err := p.runTLS(t); err != nil || p.stops != 1 || p.starts != 1 {
		t.Fatalf("not idempotent: %v %d %d", err, p.stops, p.starts)
	}
}

func TestEncryptedListenersRefuseExposedAdminHTTPSPortAndEmbeddedMaterialUntouched(t *testing.T) {
	for name, content := range map[string]string{
		"admin on a wildcard": strings.Replace(aghBase, "127.0.0.1:3000", "0.0.0.0:3000", 1),
		"https port":          aghBase + "tls:\n  port_https: 443\n",
		"embedded key":        aghBase + "tls:\n  private_key: abc\n",
	} {
		t.Run(name, func(t *testing.T) {
			p := newPolicyRig(t, content)
			if err := p.runTLS(t); err == nil {
				t.Fatal("accepted")
			}
			if raw, _ := os.ReadFile(p.path); string(raw) != content || p.stops != 0 {
				t.Fatal("the file or the service changed for a refused edit")
			}
		})
	}
}

func TestEncryptedListenersAreRolledBack(t *testing.T) {
	p := newPolicyRig(t, aghBase)
	p.failWait = true
	if err := p.runTLS(t); err == nil || !strings.Contains(err.Error(), "restored") {
		t.Fatalf("%v", err)
	}
	if raw, _ := os.ReadFile(p.path); string(raw) != aghBase {
		t.Fatalf("not restored:\n%s", raw)
	}
	p = newPolicyRig(t, aghBase)
	p.rewrite = true
	if err := p.runTLS(t); err == nil || !strings.Contains(err.Error(), "does not carry the encrypted listener") {
		t.Fatalf("%v", err)
	}
}
