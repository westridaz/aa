package dohgw

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReadyOnlyWhenTheWholeChainWorks(t *testing.T) {
	g := startGateway(t)
	st := g.s.Status()
	if st.State != "ready" || len(st.Reasons) != 0 || !st.Cert.Loaded {
		t.Fatalf("%+v", st)
	}
	// Listening alone is not readiness: break forwarding and the same open port answers 503.
	g.ag.setMode("error")
	g.waitState(t, "not_ready")
	if r := g.s.Status().Reasons; len(r) != 1 || r[0] != "forwarding" {
		t.Fatalf("reasons %v", r)
	}
	if _, err := net.Dial("tcp", g.addr); err != nil {
		t.Fatal("the port should still be open")
	}
	resp := doPOST(t, g.client(false), query(1, "example.test", t))
	resp.Body.Close()
	if resp.StatusCode != 503 || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("not ready must answer 503, got %d", resp.StatusCode)
	}
	g.ag.setMode("")
	g.waitState(t, "ready")
	resp = doPOST(t, g.client(false), query(1, "example.test", t))
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("after recovery: %d", resp.StatusCode)
	}
}

func TestCapabilityLossStopsTheGatewayFromBeingReady(t *testing.T) {
	// The upstream stops being a working DoH endpoint (for example a downgraded AdGuard Home
	// that dropped allow_unencrypted_doh answers 404): the gateway reports not ready.
	g := startGateway(t)
	g.ag.srv.Config.Handler = http.NotFoundHandler()
	g.waitState(t, "not_ready")
	if r := g.s.Status().Reasons; len(r) != 1 || r[0] != "forwarding" {
		t.Fatalf("%v", r)
	}
}

func TestCertificateExpiryMakesTheGatewayNotReady(t *testing.T) {
	g := startGateway(t)
	g.setClock(time.Now().Add(48 * time.Hour))
	g.waitState(t, "not_ready")
	r := g.s.Status().Reasons
	if len(r) == 0 || r[0] != "certificate" {
		t.Fatalf("reasons %v", r)
	}
	if g.s.Status().Cert.Reason != "expired" {
		t.Fatalf("%+v", g.s.Status().Cert)
	}
}

func TestExposureGuardChecks(t *testing.T) {
	g := startGateway(t)
	if err := g.s.guard.Check(context.Background()); err != nil {
		t.Fatalf("a clean gateway failed the guard: %v", err)
	}
	// 1. A management port that answers on a client-facing address.
	admin, _ := net.Listen("tcp", "127.0.0.1:0")
	defer admin.Close()
	go func() {
		for {
			c, err := admin.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	gd := *g.s.guard
	gd.AdminPorts = append([]int{admin.Addr().(*net.TCPAddr).Port}, gd.AdminPorts...)
	err := gd.Check(context.Background())
	if ee, ok := err.(*ExposureError); !ok || ee.Class != "management_port" {
		t.Fatalf("got %v", err)
	}
	// 2. A listener that serves the management interface instead of the gateway.
	leaf := g.s.o.Certs.(*FileCerts).cur.Load()
	imposter := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", "Basic")
		w.WriteHeader(401)
		_, _ = io.WriteString(w, "AdGuard Home")
	}))
	imposter.TLS = &tls.Config{Certificates: []tls.Certificate{*leaf}}
	imposter.StartTLS()
	defer imposter.Close()
	gd = *g.s.guard
	gd.Listen = nil
	for _, a := range []string{imposter.Listener.Addr().String()} {
		ap, _ := parseAP(a)
		gd.Listen = append(gd.Listen, ap)
	}
	err = gd.Check(context.Background())
	if ee, ok := err.(*ExposureError); !ok || ee.Class != "admin_path" {
		t.Fatalf("an imposter listener passed the guard: %v", err)
	}
	// 3. A listener whose certificate does not match is not verified and so not trusted.
	gd = *g.s.guard
	gd.TLSName = "other.example.test"
	if err := gd.Check(context.Background()); err == nil {
		t.Fatal("a name mismatch passed the guard")
	}
}

func TestExposureFailureTurnsReadinessOffAndSurfacesAsAReason(t *testing.T) {
	g := startGateway(t)
	admin, _ := net.Listen("tcp", "127.0.0.1:0")
	defer admin.Close()
	go func() {
		for {
			c, err := admin.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	g.s.guard.AdminPorts = append(g.s.guard.AdminPorts, admin.Addr().(*net.TCPAddr).Port)
	g.waitState(t, "not_ready")
	if r := g.s.Status().Reasons; len(r) != 1 || r[0] != "exposure" {
		t.Fatalf("%v", r)
	}
	resp := doPOST(t, g.client(false), query(1, "example.test", t))
	resp.Body.Close()
	if resp.StatusCode != 503 {
		t.Fatalf("an exposed host must not serve: %d", resp.StatusCode)
	}
}

func TestStartupShutdownAndListenerConflict(t *testing.T) {
	g := startGateway(t)
	// A second gateway on the same address fails fast, and releases what it had bound.
	p2, _ := Config{Listen: []string{g.addr}, TLSName: testName, CertFile: g.pki.certFile, KeyFile: g.pki.keyFile,
		Upstream: g.ag.srv.URL, AdminPorts: []int{freePort(t)}, allowLoopbackListen: true}.Validate()
	certs, _ := LoadFileCerts(g.pki.certFile, g.pki.keyFile, testName, time.Now(), g.pki.caPool)
	s2, _ := New(p2, Options{Certs: certs})
	if err := s2.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "listen") {
		t.Fatalf("a listener conflict must be fatal: %v", err)
	}
	// Two addresses where the second is taken: nothing stays bound.
	free := freePort(t)
	p3, _ := Config{Listen: []string{fmt.Sprintf("127.0.0.1:%d", free), g.addr}, TLSName: testName, CertFile: g.pki.certFile, KeyFile: g.pki.keyFile,
		Upstream: g.ag.srv.URL, AdminPorts: []int{freePort(t)}, allowLoopbackListen: true}.Validate()
	s3, _ := New(p3, Options{Certs: certs})
	if err := s3.Run(context.Background()); err == nil {
		t.Fatal("expected a listen error")
	}
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", free))
	if err != nil {
		t.Fatalf("the failed start left the first address bound: %v", err)
	}
	l.Close()
	// Clean shutdown: the port is released, the status says stopped.
	g.cancel()
	if err := <-g.done; err != nil {
		t.Fatal(err)
	}
	g.done <- nil // for the cleanup receive
	if st := g.s.Status(); st.State != "not_ready" || len(st.Reasons) != 1 || st.Reasons[0] != "stopped" {
		t.Fatalf("%+v", st)
	}
	if _, err := net.DialTimeout("tcp", g.addr, time.Second); err == nil {
		t.Fatal("the listener survived shutdown")
	}
}

func TestStatusFileIsAtomicAndHoldsNoSecrets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "status.json")
	g := startGateway(t, func(c *Config) { c.StatusFile = path })
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var st Status
	if err := json.Unmarshal(raw, &st); err != nil || st.State != "ready" {
		t.Fatalf("%v %s", err, raw)
	}
	for _, bad := range []string{"BEGIN", "privkey", g.pki.keyFile, g.pki.certFile, "dns="} {
		if strings.Contains(string(raw), bad) {
			t.Fatalf("status leaks %q", bad)
		}
	}
	if m, _ := filepath.Glob(filepath.Join(dir, ".status-*")); len(m) != 0 {
		t.Fatalf("temporary files left: %v", m)
	}
}

func TestLogsNeverContainQueriesAddressesOrCredentials(t *testing.T) {
	g := startGateway(t)
	c := g.client(false)
	secret := "very-secret-label.example.test"
	resp := doPOST(t, c, query(1, secret, t))
	resp.Body.Close()
	resp = doGET(t, c, query(2, secret, t))
	resp.Body.Close()
	req, _ := http.NewRequest("POST", "https://"+testName+"/dns-query", strings.NewReader("garbage"))
	req.Header.Set("Content-Type", dnsMessageType)
	req.Header.Set("Authorization", "Basic c2VjcmV0")
	req.Header.Set("Cookie", "token=abc123")
	resp, _ = c.Do(req)
	resp.Body.Close()
	g.raw(t, "GET /control/status?token=zzz HTTP/1.1\r\nHost: "+testName+"\r\nConnection: close\r\n\r\n")
	g.ag.setMode("error")
	resp = doPOST(t, c, query(3, secret, t))
	resp.Body.Close()
	g.cancel()
	<-g.done
	g.done <- nil
	logs := g.logs.String()
	for _, bad := range []string{"secret", "dns=", "abc123", "c2VjcmV0", "token", "Basic", "example.test/"} {
		if strings.Contains(logs, bad) {
			t.Fatalf("the log contains %q:\n%s", bad, logs)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		if !strings.HasPrefix(line, "listening on ") && !strings.HasPrefix(line, "readiness changed: ") {
			t.Fatalf("unexpected log line %q: only lifecycle and readiness lines may be logged", line)
		}
	}
	if !strings.Contains(logs, "listening on") {
		t.Fatalf("lifecycle line missing:\n%s", logs)
	}
	_ = log.Ldate
}

func TestCountersAreClassesNotContent(t *testing.T) {
	g := startGateway(t)
	g.raw(t, "GET /nope HTTP/1.1\r\nHost: "+testName+"\r\nConnection: close\r\n\r\n")
	resp := doPOST(t, g.client(false), query(1, "x.test", t))
	resp.Body.Close()
	c := g.s.Status().Counters
	if c["ok"] < 1 || c["not_found"] < 1 {
		t.Fatalf("%v", c)
	}
}
