//go:build realdot

package main

// R6.4.4: the local DNS-over-TLS link with the REAL programs: AdGuard Home (both pinned releases, as a service), Unbound, the agent's own
// production wiring and the manager's own CA and signing code. It changes the machine it runs on, so it runs only on a throw-away one:
//
//	AA_DOT_REAL=throwaway AA_DOT_SIGNER="python .../backend/tests/dot_signer.py" AGH_BIN_CURRENT=... AGH_BIN_LEGACY=... go test -tags realdot -run TestRealLocalDoT
//
// Every certificate is synthetic. DNS answers come from Unbound's own local data, so nothing depends on the internet.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"adguard-admin/agent/internal/activation"
	"adguard-admin/agent/internal/aghtrust"
	"adguard-admin/agent/internal/certstore"
	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/roles"
	"adguard-admin/agent/internal/roles/adguard"
	"adguard-admin/agent/internal/roles/unbounddot"
	"adguard-admin/agent/internal/services"
)

const (
	realHost  = "dns1-7.unbound.fournine.ltd"
	realOther = "dns2-8.unbound.fournine.ltd"
	realWeb   = "http://127.0.0.1:3053"
	realDNS   = "127.0.0.1:5453"
	plainUp   = "127.0.0.1:5335"
	dotUp     = "tls://" + realHost + ":8535"
)

func sh(t *testing.T, stdin string, name string, args ...string) (string, error) {
	t.Helper()
	c := exec.Command(name, args...)
	c.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	err := c.Run()
	if err != nil {
		err = fmt.Errorf("%s %v: %v: %s", name, args, err, errb.String())
	}
	return out.String(), err
}

func must(t *testing.T, stdin string, name string, args ...string) string {
	t.Helper()
	out, err := sh(t, stdin, name, args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func putFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

type realRig struct {
	t      *testing.T
	pkiDir string
	signer []string
	dirs   config.Dirs
	dot    *unbounddot.Role
	trust  *aghtrust.Env
	ctx    context.Context
}

func (r *realRig) manager(stdin string, args ...string) string {
	r.t.Helper()
	return must(r.t, stdin, r.signer[0], append(append(append([]string{}, r.signer[1:]...), r.pkiDir), args...)...)
}

// issue is one pass of the manager: request, sign, install.
func (r *realRig) issue(name string) certstore.Info {
	r.t.Helper()
	csr, err := r.dot.Ident.CSR(name)
	if err != nil {
		r.t.Fatal(err)
	}
	info, err := r.dot.Ident.Install([]byte(r.manager(string(csr), "sign", name)), []byte(r.manager("", "ca")), r.trust.TrustedCA())
	if err != nil {
		r.t.Fatal(err)
	}
	return info
}

func (r *realRig) converge(enabled bool, name string) error {
	r.t.Helper()
	raw, _ := json.Marshal(map[string]any{"enabled": enabled, "tls_name": name})
	spec, err := r.dot.Decode(raw)
	if err != nil {
		r.t.Fatal(err)
	}
	_, err = r.dot.Converge(r.ctx, spec, "", func(string, string) {})
	return err
}

func (r *realRig) check() map[string]any {
	b, _ := json.Marshal(r.dot.Check(r.ctx))
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

func aghPost(path string, body any) (string, error) {
	b, _ := json.Marshal(body)
	c := &http.Client{Timeout: 60 * time.Second}
	resp, err := c.Post(realWeb+path, "application/json", bytes.NewReader(b))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("%s: %d %s", path, resp.StatusCode, out)
	}
	return string(out), nil
}

// aghTest is AdGuard Home's OWN test of one upstream: its process, its roots, its name lookup. "" means it accepted the upstream.
func (r *realRig) aghTest(upstream string) string {
	r.t.Helper()
	out, err := aghPost("/control/test_upstream_dns", map[string]any{"upstream_dns": []string{upstream}, "bootstrap_dns": []string{"127.0.0.1:9"}, "fallback_dns": []string{}, "private_upstream": []string{}})
	if err != nil {
		r.t.Fatal(err)
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		r.t.Fatal(out)
	}
	if m[upstream] == "OK" {
		return ""
	}
	return m[upstream]
}

func (r *realRig) setUpstream(u string) {
	r.t.Helper()
	if _, err := aghPost("/control/dns_config", map[string]any{"upstream_dns": []string{u}, "bootstrap_dns": []string{"127.0.0.1:9"}, "cache_size": 0, "cache_enabled": false}); err != nil {
		r.t.Fatal(err)
	}
}

// resolves asks AdGuard Home a name only Unbound knows.
func (r *realRig) resolves() bool {
	ok, _ := unbounddot.AskA(r.ctx, realDNS, "only-unbound.test.")
	return ok
}

func (r *realRig) pid() int {
	r.t.Helper()
	p, err := r.trust.MainPID(r.ctx)
	if err != nil {
		r.t.Fatal(err)
	}
	return p
}

func (r *realRig) waitUp() {
	r.t.Helper()
	for i := 0; i < 60; i++ {
		if _, err := unbounddot.AskA(r.ctx, realDNS, "only-unbound.test."); err == nil {
			if resp, err := http.Get(realWeb + "/control/status"); err == nil {
				resp.Body.Close()
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	r.t.Fatal("AdGuard Home did not come up: " + must(r.t, "", "sh", "-c", "tail -40 /opt/AdGuardHome/agh.log; true"))
}

func (r *realRig) apply(action string) (aghtrust.Last, error) {
	r.t.Helper()
	p, err := r.trust.Preview(r.ctx, action)
	if err != nil || len(p.Refusals) > 0 {
		r.t.Fatalf("preview %s: %v %v", action, err, p.Refusals)
	}
	return r.trust.Apply(r.ctx, action, p.Hash)
}

// serveDoT is a synthetic DoT server, used for names and certificates Unbound would never be given.
func serveDoT(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"dot"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for {
					var n uint16
					if binary.Read(c, binary.BigEndian, &n) != nil {
						return
					}
					q := make([]byte, n)
					if _, err := io.ReadFull(c, q); err != nil || n < 12 {
						return
					}
					end := 12
					for end < len(q) && q[end] != 0 {
						end += int(q[end]) + 1
					}
					end += 5
					if end > len(q) {
						return
					}
					a := append([]byte{}, q[:end]...)
					a[2], a[3] = 0x81, 0x83 // no such name: AdGuard Home's test wants a valid answer without records
					copy(a[4:12], []byte{0, 1, 0, 0, 0, 0, 0, 0})
					_ = binary.Write(c, binary.BigEndian, uint16(len(a)))
					_, _ = c.Write(a)
				}
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}

func leafFrom(t *testing.T, caPEM, caKeyPEM string, edit func(*x509.Certificate)) tls.Certificate {
	t.Helper()
	pair, err := tls.X509KeyPair([]byte(caPEM), []byte(caKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(pair.Certificate[0])
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "synthetic"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	edit(c)
	der, err := x509.CreateCertificate(rand.Reader, c, ca, &k.PublicKey, pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.Raw}, PrivateKey: k}
}

// publicStandIn is a CA in the machine's normal root directory: it stands for the public CAs AdGuard Home must keep trusting.
func publicStandIn(t *testing.T) (caPEM, keyPEM string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic stand-in for a public CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	caPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	f := "/etc/ssl/certs/aa-synthetic-public.pem"
	putFile(t, f, caPEM, 0o644)
	t.Cleanup(func() { os.Remove(f) })
	return caPEM, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
}

func readsAs(user, path string) bool {
	return exec.Command("runuser", "-u", user, "--", "cat", path).Run() == nil
}

func TestRealLocalDoTBetweenAdGuardHomeAndUnbound(t *testing.T) {
	if os.Getenv("AA_DOT_REAL") != "throwaway" || os.Getuid() != 0 {
		t.Fatal("this test changes the machine: run it as root on a throw-away one with AA_DOT_REAL=throwaway")
	}
	for _, v := range []struct {
		name, env string
		schema    int
	}{{"current", "AGH_BIN_CURRENT", 35}, {"legacy", "AGH_BIN_LEGACY", 33}} {
		t.Run(v.name, func(t *testing.T) { realDoT(t, os.Getenv(v.env), v.schema) })
	}
}

func realDoT(t *testing.T, bin string, schema int) {
	step := func(f string, a ...any) { t.Helper(); t.Logf("PROVED "+f, a...) }
	hostsBefore, err := os.ReadFile("/etc/hosts")
	if err != nil {
		t.Fatal(err)
	}
	// ---- the machine: a managed Unbound's fragment, AdGuard Home as a service, the operator's own hosts entries ----
	_, _ = sh(t, "", "systemctl", "stop", "AdGuardHome")
	_ = os.RemoveAll("/opt/AdGuardHome")
	putFile(t, unbounddot.MainFrag, `# managed (fixture)
server:
    interface: 127.0.0.1
    port: 5335
    do-ip6: no
    local-zone: "root-servers.net." transparent
    local-data: "a.root-servers.net. A 198.41.0.4"
    local-zone: "only-unbound.test." static
    local-data: "only-unbound.test. A 192.0.2.77"
`, 0o644)
	must(t, "", "systemctl", "restart", "unbound")
	b, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	putFile(t, "/opt/AdGuardHome/AdGuardHome", string(b), 0o755)
	putFile(t, adguardYAML, fmt.Sprintf(`http:
  address: 127.0.0.1:3053
dns:
  bind_hosts:
    - 127.0.0.1
  port: 5453
  upstream_dns:
    - %s
  bootstrap_dns:
    - 127.0.0.1:9
tls:
  port_https: 0
schema_version: %d
`, plainUp, schema), 0o600)
	putFile(t, "/etc/systemd/system/AdGuardHome.service", `[Unit]
Description=AdGuard Home (synthetic fixture)
StartLimitIntervalSec=0
[Service]
ExecStart=/opt/AdGuardHome/AdGuardHome -c /opt/AdGuardHome/AdGuardHome.yaml -w /opt/AdGuardHome --no-check-update -l /opt/AdGuardHome/agh.log
Restart=no
`, 0o644)
	// the test restarts Unbound far more often than any host would; systemd's limit of five starts in ten seconds is not what is tested
	const limit = "/etc/systemd/system/unbound.service.d/aa-fixture.conf"
	putFile(t, limit, "[Unit]\nStartLimitIntervalSec=0\n", 0o644)
	putFile(t, "/etc/hosts", string(hostsBefore)+fmt.Sprintf("127.0.0.1 %s\n127.0.0.1 %s dns.fournine.ltd public-standin.test\n", realHost, realOther), 0o644)
	t.Cleanup(func() {
		_, _ = sh(t, "", "systemctl", "stop", "AdGuardHome")
		_ = os.WriteFile("/etc/hosts", hostsBefore, 0o644)
		for _, p := range []string{unbounddot.DropIn, unbounddot.CertDir, "/etc/systemd/system/AdGuardHome.service.d", aghtrust.Dir, limit} {
			_ = os.RemoveAll(p)
		}
		_, _ = sh(t, "", "systemctl", "daemon-reload")
	})
	must(t, "", "systemctl", "daemon-reload")
	must(t, "", "systemctl", "restart", "AdGuardHome")

	// ---- the agent: production wiring, a short test grant in a throw-away directory ----
	base := t.TempDir()
	d := config.Dirs{Config: filepath.Join(base, "cfg"), State: filepath.Join(base, "state")}
	for _, p := range []string{d.Config, d.State} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	grants := &activation.Store{Path: filepath.Join(base, "activation.json")}
	if err := grants.Replace([]activation.Grant{{Kind: "dot", Scope: activation.ScopeTest, ID: "FIXTURE", Expires: time.Now().Add(2 * time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	activation.Install(grants)
	host := services.Host{R: execx.Real{}}
	dot := unbounddot.New(unbounddot.Env{Run: host.R}, d, filepath.Join(d.State, "unbound-dot"))
	mgr := roles.NewManager(d, log.New(io.Discard, "", 0), adguard.New(host), dot)
	if _, err := mgr.Put("adguard", []byte(`{"enabled":true,"install_method":"bare_metal","admin_username":"admin","admin_password":"fixture-only-1","web_port":3053,"dns_port":5453}`)); err != nil {
		t.Fatal(err)
	}
	r := &realRig{t: t, pkiDir: t.TempDir(), signer: strings.Fields(os.Getenv("AA_DOT_SIGNER")), dirs: d, dot: dot, trust: newDotTrust(d, mgr, host, dot), ctx: context.Background()}
	r.waitUp()
	if !r.resolves() {
		t.Fatal("the fixture does not resolve over plain DNS")
	}

	// ---- the public certificate is on this host too, and must stay out of reach of Unbound ----
	pubCA, pubKey := publicStandIn(t)
	must(t, "", "systemctl", "restart", "AdGuardHome") // the stand-in is part of its normal roots from the start
	r.waitUp()
	wild := leafFrom(t, pubCA, pubKey, func(c *x509.Certificate) { c.DNSNames = []string{"*.fournine.ltd", "public-standin.test"} })
	wk, _ := x509.MarshalPKCS8PrivateKey(wild.PrivateKey)
	wildKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: wk})
	wildCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: wild.Certificate[0]})
	winfo, err := certstore.Structural(wildCert, wildKey)
	if err != nil {
		t.Fatal(err)
	}
	public := &certstore.Store{Dir: d.Certs()}
	if _, err := public.PromoteManaged(wildCert, wildKey, winfo); err != nil {
		t.Fatal(err)
	}
	if err := r.converge(true, realHost); err == nil {
		t.Fatal("DoT came up without a certificate of its own")
	}

	// ---- the listener with its own certificate ----
	first := r.issue(realHost)
	if err := r.converge(true, realHost); err != nil {
		t.Fatal(err)
	}
	c := r.check()
	if c["listening"] != true || c["plain_dns_ok"] != true || c["effective_config_ok"] != true || c["problems"] != nil {
		t.Fatalf("%v", c)
	}
	step("Unbound serves this host's own certificate %s, checked strictly against the private CA only", first.Fingerprint[:12])

	gen := filepath.Join(unbounddot.CertDir, "gen-"+first.Fingerprint[:12], "privkey.pem")
	if !readsAs("unbound", gen) || readsAs("nobody", gen) || readsAs("unbound", public.LiveKeyPath()) || readsAs("unbound", dot.Ident.Certs().LiveKeyPath()) {
		t.Fatal("the wrong accounts can read the keys")
	}
	_ = filepath.Walk("/etc/unbound", func(p string, fi os.FileInfo, _ error) error {
		if fi != nil && fi.Mode().IsRegular() {
			if b, _ := os.ReadFile(p); bytes.Contains(b, bytes.TrimSpace(wildKey)) {
				t.Fatalf("the public key is in %s", p)
			}
		}
		return nil
	})
	step("the unbound account reads its own key and cannot read the public certificate's key; no copy of that key is under /etc/unbound")

	// ---- trust: none before, none without a restart, then only for this name ----
	refused := func(what, up, want string) {
		t.Helper()
		if got := r.aghTest(up); got == "" || !strings.Contains(got, want) {
			t.Fatalf("%s: AdGuard Home answered %q, want a refusal with %q", what, got, want)
		}
		step("AdGuard Home refuses %s (%s)", what, want)
	}
	accepted := func(what, up string) {
		t.Helper()
		if got := r.aghTest(up); got != "" {
			t.Fatalf("%s: AdGuard Home refuses it: %s", what, got)
		}
		step("AdGuard Home accepts %s", what)
	}
	standin := "tls://public-standin.test:" + serveDoT(t, wild)
	refused("the local listener before it trusts the private CA", dotUp, "unknown authority")
	accepted("a certificate from its normal roots, before the change", standin)

	// a CA added to the machine's roots while AdGuard Home runs does not count: a restart is needed, whichever way the CA is installed
	const late = "/etc/ssl/certs/aa-synthetic-late.pem"
	putFile(t, late, r.manager("", "ca"), 0o644)
	got := r.aghTest(dotUp)
	_ = os.Remove(late)
	if !strings.Contains(got, "unknown authority") {
		t.Fatalf("without a restart: %q", got)
	}
	step("a CA installed while AdGuard Home runs is not used until it restarts")

	res := dot.Resolve(r.ctx, unbounddot.ResolveRequest{Name: realHost, Bootstrap: []string{"127.0.0.1:9"}})
	if !res.OK || !res.HostsFirst {
		t.Fatalf("%+v", res)
	}
	if got := dot.Resolve(r.ctx, unbounddot.ResolveRequest{Name: "dns9-9.unbound.fournine.ltd", Bootstrap: []string{"127.0.0.1:9"}}); got.OK {
		t.Fatal("a name without a mapping was proved")
	}
	step("the name leads to 127.0.0.1 in the hosts file of AdGuard Home's own process, which it asks first")

	st := r.trust.Status(r.ctx)
	if !st.Supported || st.Installed || st.Active || !st.PlainDNS {
		t.Fatalf("%+v", st)
	}
	pid := r.pid()
	last, err := r.apply("install")
	if err != nil || last.Outcome != aghtrust.Done {
		t.Fatalf("%+v %v", last, err)
	}
	if r.pid() == pid {
		t.Fatal("AdGuard Home was not restarted")
	}
	r.waitUp()
	st = r.trust.Status(r.ctx)
	if !st.Installed || !st.Active || !st.PlainDNS || !r.resolves() {
		t.Fatalf("%+v", st)
	}
	accepted("the local listener, after one approved restart", dotUp)
	accepted("a certificate from its normal roots, still", standin)
	b, _ = os.ReadFile("/etc/ssl/certs/ca-certificates.crt")
	own, _ := os.ReadFile(dot.Ident.Certs().LiveCertPath())
	if ents, _ := filepath.Glob("/etc/ssl/certs/*dot*"); len(ents) != 0 || bytes.Contains(b, []byte(strings.TrimSpace(r.manager("", "ca")))) || len(own) == 0 {
		t.Fatal("the private CA is in the machine's trust store")
	}
	if out, err := sh(t, "", "openssl", "s_client", "-connect", "127.0.0.1:8535", "-servername", realHost, "-verify_return_error", "-brief"); err == nil || !strings.Contains(err.Error(), "verif") {
		t.Fatalf("another program on the host did not refuse the certificate: %s %v", out, err)
	}
	step("another program on the same host (openssl, system roots) does not trust the private CA")

	// ---- strict names, with certificates only the CA key itself could make ----
	ca, caKey := r.manager("", "ca"), r.manager("", "key")
	refused("this host's certificate under another host's name", "tls://"+realOther+":8535", realHost)
	forged := func(names []string, ips []net.IP) string {
		return serveDoT(t, leafFrom(t, ca, caKey, func(c *x509.Certificate) { c.DNSNames, c.IPAddresses = names, ips }))
	}
	refused("a public name signed by the private CA", "tls://dns.fournine.ltd:"+forged([]string{"dns.fournine.ltd"}, nil), "not permitted")
	refused("an IP address signed by the private CA", "tls://127.0.0.1:"+forged(nil, []net.IP{net.ParseIP("127.0.0.1")}), "excluded")

	// ---- the upstream over DoT only ----
	r.setUpstream(dotUp)
	if !r.resolves() {
		t.Fatal("AdGuard Home does not resolve over the local DoT link")
	}
	if p, _ := r.trust.Preview(r.ctx, "remove"); len(p.Refusals) == 0 {
		t.Fatal("the trust could be removed while AdGuard Home uses the listener")
	}
	step("AdGuard Home resolves a name only Unbound knows, over DNS-over-TLS only")

	// ---- renewal: Unbound restarts, AdGuard Home does not ----
	pid = r.pid()
	second := r.issue(realHost)
	if err := r.converge(true, realHost); err != nil {
		t.Fatal(err)
	}
	if c := r.check(); second.Fingerprint == first.Fingerprint || c["listening"] != true || c["certificate"].(map[string]any)["fingerprint"] != second.Fingerprint {
		t.Fatalf("%v", c)
	}
	if !r.resolves() || r.pid() != pid {
		t.Fatal("the renewal disturbed AdGuard Home")
	}
	accepted("the renewed certificate, without a restart", dotUp)

	// ---- a renewal that fails goes back, with real restarts ----
	third := r.issue(realHost)
	calls := 0
	dot.Env.Handshake = func(string, string, *x509.CertPool) error {
		if calls++; calls == 1 {
			return errors.New("injected failure")
		}
		return nil
	}
	err = r.converge(true, realHost)
	dot.Env.Handshake = nil
	if err == nil || !strings.Contains(err.Error(), "previous state was restored") {
		t.Fatalf("%v", err)
	}
	if b, _ := os.ReadFile(unbounddot.DropIn); !strings.Contains(string(b), second.Fingerprint[:12]) || strings.Contains(string(b), third.Fingerprint[:12]) || !r.resolves() {
		t.Fatal("the previous certificate does not serve again")
	}
	step("a failed renewal returned to the previous certificate and the link kept working")
	if err := r.converge(true, realHost); err != nil {
		t.Fatal(err)
	}

	// ---- another CA is refused while AdGuard Home trusts this one ----
	csr, _ := dot.Ident.CSR(realHost)
	otherPKI := t.TempDir()
	r2 := *r
	r2.pkiDir = otherPKI
	if _, err := dot.Ident.Install([]byte(r2.manager(string(csr), "sign", realHost)), []byte(r2.manager("", "ca")), r.trust.TrustedCA()); err == nil {
		t.Fatal("a certificate from another CA was installed")
	}
	step("a certificate from another CA is refused while AdGuard Home trusts the current one")

	// ---- withdrawal, in order; and a trust change that fails goes back ----
	r.setUpstream(plainUp)
	realPlain := r.trust.PlainDNS
	n := 0
	r.trust.Tries = 5
	r.trust.PlainDNS = func(ctx context.Context) (bool, error) {
		if n++; n > 1 && n <= 6 { // after the restart, for the whole time it is waited for
			return false, errors.New("injected failure")
		}
		return realPlain(ctx)
	}
	p, err := r.trust.Preview(r.ctx, "remove")
	if err != nil || len(p.Refusals) != 0 {
		t.Fatalf("%v %v", err, p.Refusals)
	}
	last, err = r.trust.Apply(r.ctx, "remove", p.Hash)
	r.trust.PlainDNS, r.trust.Tries = realPlain, 0
	if err != nil {
		t.Fatal(err)
	}
	st = r.trust.Status(r.ctx)
	if last.Outcome != aghtrust.RolledBack || !st.Installed || !st.Active {
		t.Fatalf("%+v %+v", last, st)
	}
	r.waitUp()
	accepted("the local listener after a failed change was put back ("+last.Outcome+")", dotUp)

	if err := r.converge(false, realHost); err != nil {
		t.Fatal(err)
	}
	last, err = r.apply("remove")
	if err != nil || last.Outcome != aghtrust.Done {
		t.Fatalf("%+v %v", last, err)
	}
	r.waitUp()
	if _, err := os.Stat(aghtrust.Dir); err == nil {
		t.Fatal("the CA is still on the host")
	}
	if st = r.trust.Status(r.ctx); st.Installed || st.Active || !r.resolves() {
		t.Fatalf("%+v", st)
	}
	if _, err := os.Stat(unbounddot.CertDir); err == nil {
		t.Fatal("a key copy for Unbound is still there")
	}
	// the listener is gone, so a synthetic one shows that the trust is gone too
	srv := leafFrom(t, ca, caKey, func(c *x509.Certificate) { c.DNSNames = []string{realHost} })
	refused("the private CA after the withdrawal", "tls://"+realHost+":"+serveDoT(t, srv), "unknown authority")
	accepted("a certificate from its normal roots, after the withdrawal", standin)
}
