package adminaccess

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A stand-in for AdGuard Home: a REAL HTTP server on loopback that behaves like its login gate.
func fakeAdGuard(t *testing.T) (addr string, hits *int) {
	t.Helper()
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		if r.URL.Path == "/control/status" && r.Header.Get("Authorization") == "" && r.Header.Get("Cookie") == "" {
			w.WriteHeader(401)
			_, _ = io.WriteString(w, "Unauthorized")
			return
		}
		_, _ = io.WriteString(w, "AdGuard Home "+r.URL.Path)
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://"), &n
}

func freePort(t *testing.T, network, ip string) int {
	t.Helper()
	l, err := net.Listen(network, net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Skipf("no %s on this host: %v", network, err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func testServer() *Server {
	s := New(nil)
	s.CheckAddr = nil // tests bind loopback, which production refuses for a spec
	return s
}

func get(t *testing.T, url string, c *http.Client) (int, string, error) {
	t.Helper()
	if c == nil {
		c = &http.Client{Timeout: 3 * time.Second}
	}
	resp, err := c.Get(url)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), nil
}

func direct(name, bind string, port int, up string, trusted ...string) Listener {
	return Listener{Name: name, Kind: KindDirect, Bind: bind, Port: port, Scheme: "http", Trusted: trusted, Upstream: up}
}

func TestForwardsToUpstreamAndKeepsAuthentication(t *testing.T) {
	up, _ := fakeAdGuard(t)
	p := freePort(t, "tcp4", "127.0.0.1")
	s := testServer()
	defer s.Close()
	if err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{direct("lan-v4", "127.0.0.1", p, up, "127.0.0.0/8")}}); err != nil {
		t.Fatal(err)
	}
	code, body, err := get(t, fmt.Sprintf("http://127.0.0.1:%d/control/status", p), nil)
	if err != nil || code != 401 {
		t.Fatalf("AdGuard's own authentication must still answer: %d %v %q", code, err, body)
	}
	code, body, _ = get(t, fmt.Sprintf("http://127.0.0.1:%d/login.html", p), nil)
	if code != 200 || !strings.Contains(body, "AdGuard Home /login.html") {
		t.Fatalf("login page not forwarded: %d %q", code, body)
	}
}

func TestIPv6ListenerAndTrustedNetworks(t *testing.T) {
	up, _ := fakeAdGuard(t)
	p := freePort(t, "tcp6", "::1")
	s := testServer()
	defer s.Close()
	if err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{direct("lan-v6", "::1", p, up, "::1/128")}}); err != nil {
		t.Fatal(err)
	}
	if code, _, err := get(t, fmt.Sprintf("http://[::1]:%d/login.html", p), nil); err != nil || code != 200 {
		t.Fatalf("trusted IPv6 client refused: %d %v", code, err)
	}
	// the same listener with a network that does not contain the client: the connection is closed, no response.
	if err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{direct("lan-v6", "::1", p, up, "2001:db8::/32")}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := get(t, fmt.Sprintf("http://[::1]:%d/login.html", p), nil); err == nil {
		t.Fatal("an untrusted client must get no answer at all")
	}
}

func TestUntrustedNetworkNeverReachesTheUpstream(t *testing.T) {
	up, hits := fakeAdGuard(t)
	p := freePort(t, "tcp4", "127.0.0.1")
	s := testServer()
	defer s.Close()
	if err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{direct("lan", "127.0.0.1", p, up, "10.0.0.0/8")}}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, _, err := get(t, fmt.Sprintf("http://127.0.0.1:%d/", p), nil); err == nil {
			t.Fatal("untrusted client was answered")
		}
	}
	if *hits != 0 {
		t.Fatalf("the upstream saw %d requests from an untrusted client", *hits)
	}
	st := s.Status(context.Background())
	if len(st) != 1 || st[0].Denied < 3 || st[0].Accepted != 0 {
		t.Fatalf("status must count refusals: %+v", st)
	}
}

func TestChangingPolicyDoesNotRebindOrDropTheListener(t *testing.T) {
	up, _ := fakeAdGuard(t)
	p := freePort(t, "tcp4", "127.0.0.1")
	s := testServer()
	defer s.Close()
	sp := &Spec{Enabled: true, Listeners: []Listener{direct("lan", "127.0.0.1", p, up, "10.0.0.0/8")}}
	if err := s.Apply(sp); err != nil {
		t.Fatal(err)
	}
	before := s.ls["lan"]
	sp2 := &Spec{Enabled: true, Listeners: []Listener{direct("lan", "127.0.0.1", p, up, "127.0.0.0/8")}}
	if err := s.Apply(sp2); err != nil {
		t.Fatal(err)
	}
	if s.ls["lan"] != before {
		t.Fatal("a policy change must not replace the socket")
	}
	if code, _, err := get(t, fmt.Sprintf("http://127.0.0.1:%d/login.html", p), nil); err != nil || code != 200 {
		t.Fatalf("new policy not in force: %d %v", code, err)
	}
}

func TestApplyIsTransactionalWhenAPortIsTaken(t *testing.T) {
	up, _ := fakeAdGuard(t)
	p1 := freePort(t, "tcp4", "127.0.0.1")
	taken, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	p2 := taken.Addr().(*net.TCPAddr).Port
	s := testServer()
	defer s.Close()
	if err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{direct("a", "127.0.0.1", p1, up, "127.0.0.0/8")}}); err != nil {
		t.Fatal(err)
	}
	err = s.Apply(&Spec{Enabled: true, Listeners: []Listener{
		direct("a", "127.0.0.1", p1, up, "127.0.0.0/8"), direct("b", "127.0.0.1", p2, up, "127.0.0.0/8")}})
	if err == nil || !strings.Contains(err.Error(), "cannot listen") {
		t.Fatalf("a port that is in use must be reported: %v", err)
	}
	if code, _, e := get(t, fmt.Sprintf("http://127.0.0.1:%d/login.html", p1), nil); e != nil || code != 200 {
		t.Fatalf("the working listener must survive a failed change: %d %v", code, e)
	}
	st := s.Status(context.Background())
	var failed bool
	for _, x := range st {
		if x.Name == "b" && x.State == "failed" && x.Error != "" {
			failed = true
		}
	}
	if !failed {
		t.Fatalf("the failed listener must be visible with its reason: %+v", st)
	}
}

func TestDisablingClosesEveryListener(t *testing.T) {
	up, _ := fakeAdGuard(t)
	p := freePort(t, "tcp4", "127.0.0.1")
	s := testServer()
	defer s.Close()
	if err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{direct("lan", "127.0.0.1", p, up, "127.0.0.0/8")}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Apply(&Spec{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := get(t, fmt.Sprintf("http://127.0.0.1:%d/", p), nil); err == nil {
		t.Fatal("the port must be closed once disabled")
	}
	if len(s.Status(context.Background())) != 0 {
		t.Fatal("no listener may remain")
	}
}

func TestUpstreamDownGivesBadGatewayNotAHang(t *testing.T) {
	dead := freePort(t, "tcp4", "127.0.0.1")
	p := freePort(t, "tcp4", "127.0.0.1")
	s := testServer()
	defer s.Close()
	if err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{direct("lan", "127.0.0.1", p, fmt.Sprintf("127.0.0.1:%d", dead), "127.0.0.0/8")}}); err != nil {
		t.Fatal(err)
	}
	code, _, err := get(t, fmt.Sprintf("http://127.0.0.1:%d/", p), nil)
	if err != nil || code != 502 {
		t.Fatalf("want 502, got %d %v", code, err)
	}
	st := s.Status(context.Background())
	if st[0].UpstreamReachable == nil || *st[0].UpstreamReachable {
		t.Fatalf("status must say the upstream is not reachable: %+v", st[0])
	}
}

func selfSigned(t *testing.T, dir, name string) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	kb, _ := x509.MarshalECPrivateKey(k)
	certFile, keyFile = filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	_ = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
	pool = x509.NewCertPool()
	c, _ := x509.ParseCertificate(der)
	pool.AddCert(c)
	return
}

func TestHTTPSUsesTheManagedCertificateAndVerifiesByName(t *testing.T) {
	up, _ := fakeAdGuard(t)
	dir := t.TempDir()
	cf, kf, pool := selfSigned(t, dir, "dns-test.example.net")
	p := freePort(t, "tcp4", "127.0.0.1")
	s := testServer()
	defer s.Close()
	l := direct("lan", "127.0.0.1", p, up, "127.0.0.0/8")
	l.Scheme = "https"
	if err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{l}, CertFile: cf, KeyFile: kf}); err != nil {
		t.Fatal(err)
	}
	// Verified by name: the connection goes to the IP, the name is what the certificate must match.
	good := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "dns-test.example.net"},
	}}
	if code, body, err := get(t, fmt.Sprintf("https://127.0.0.1:%d/login.html", p), good); err != nil || code != 200 || !strings.Contains(body, "AdGuard") {
		t.Fatalf("verified https failed: %d %v", code, err)
	}
	// An IP-literal URL is NOT covered by a DNS-name certificate: honest verification must fail.
	ipClient := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	if _, _, err := get(t, fmt.Sprintf("https://127.0.0.1:%d/login.html", p), ipClient); err == nil {
		t.Fatal("a DNS-name certificate must not validate for an IP connection")
	}
	// plain HTTP against the https listener is not served
	if code, body, err := get(t, fmt.Sprintf("http://127.0.0.1:%d/login.html", p), nil); err == nil && code == 200 && strings.Contains(body, "AdGuard Home") {
		t.Fatal("plain HTTP must not reach AdGuard through an https listener")
	}
}

func TestHTTPSWithoutALoadableCertificateFailsSafe(t *testing.T) {
	up, _ := fakeAdGuard(t)
	p := freePort(t, "tcp4", "127.0.0.1")
	s := testServer()
	defer s.Close()
	l := direct("lan", "127.0.0.1", p, up, "127.0.0.0/8")
	l.Scheme = "https"
	err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{l}, CertFile: "/nonexistent/c.pem", KeyFile: "/nonexistent/k.pem"})
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("expected a certificate error, got %v", err)
	}
	if _, _, e := get(t, fmt.Sprintf("http://127.0.0.1:%d/", p), nil); e == nil {
		t.Fatal("nothing may listen after a failed https start (no silent fallback to http)")
	}
}

func TestVIPChainTrustsTheDirectorNotTheOriginalClient(t *testing.T) {
	// backend direct listener, then a "director" vip listener forwarding to it: the backend sees the director.
	up, hits := fakeAdGuard(t)
	pb := freePort(t, "tcp4", "127.0.0.1")
	pv := freePort(t, "tcp4", "127.0.0.1")
	be := testServer()
	dr := testServer()
	defer be.Close()
	defer dr.Close()
	// backend trusts only 10.0.0.0/8 (a director elsewhere): the loopback "director" is refused by the backend.
	if err := be.Apply(&Spec{Enabled: true, Listeners: []Listener{direct("lan", "127.0.0.1", pb, up, "10.0.0.0/8")}}); err != nil {
		t.Fatal(err)
	}
	vip := Listener{Name: "vip", Kind: KindVIP, Bind: "127.0.0.1", Port: pv, Scheme: "http", Trusted: []string{"127.0.0.0/8"}, Upstream: fmt.Sprintf("127.0.0.1:%d", pb)}
	if err := dr.Apply(&Spec{Enabled: true, Listeners: []Listener{vip}}); err != nil {
		t.Fatal(err)
	}
	code, _, _ := get(t, fmt.Sprintf("http://127.0.0.1:%d/login.html", pv), nil)
	if code == 200 || *hits != 0 {
		t.Fatalf("the backend must refuse a director it does not trust (code %d, hits %d)", code, *hits)
	}
	// once the backend trusts the director's address, the chain works.
	if err := be.Apply(&Spec{Enabled: true, Listeners: []Listener{direct("lan", "127.0.0.1", pb, up, "127.0.0.0/8")}}); err != nil {
		t.Fatal(err)
	}
	if code, _, err := get(t, fmt.Sprintf("http://127.0.0.1:%d/login.html", pv), nil); err != nil || code != 200 {
		t.Fatalf("chain failed: %d %v", code, err)
	}
}

func TestVIPListenerDialsFromItsPinnedSourceAddress(t *testing.T) {
	// The backend trusts exactly one address (the director's pinned source); a different source is refused.
	up, hits := fakeAdGuard(t)
	pb := freePort(t, "tcp4", "127.0.0.1")
	pv := freePort(t, "tcp4", "127.0.0.1")
	be, dr := testServer(), testServer()
	defer be.Close()
	defer dr.Close()
	if err := be.Apply(&Spec{Enabled: true, Listeners: []Listener{direct("hop", "127.0.0.1", pb, up, "127.0.0.2/32")}}); err != nil {
		t.Fatal(err)
	}
	vip := Listener{Name: "vip", Kind: KindVIP, Bind: "127.0.0.1", Port: pv, Scheme: "http", Trusted: []string{"127.0.0.0/8"},
		Upstream: fmt.Sprintf("127.0.0.1:%d", pb), UpstreamSource: "127.0.0.2"}
	if err := dr.Apply(&Spec{Enabled: true, Listeners: []Listener{vip}}); err != nil {
		t.Fatal(err)
	}
	if code, _, err := get(t, fmt.Sprintf("http://127.0.0.1:%d/login.html", pv), nil); err != nil || code != 200 {
		t.Fatalf("pinned source 127.0.0.2 is trusted by the backend: %d %v", code, err)
	}
	vip.UpstreamSource = "127.0.0.3"
	if err := dr.Apply(&Spec{Enabled: true, Listeners: []Listener{vip}}); err != nil {
		t.Fatal(err)
	}
	before := *hits
	code, _, _ := get(t, fmt.Sprintf("http://127.0.0.1:%d/login.html", pv), nil)
	if code == 200 || *hits != before {
		t.Fatalf("an untrusted source address must not reach AdGuard (code %d)", code)
	}
}

func TestUpstreamSourceValidation(t *testing.T) {
	s := okSpec()
	s.Listeners[2].UpstreamSource = "10.0.1.170"
	if err := s.Validate(); err != nil {
		t.Fatalf("a director's own address is a valid source: %v", err)
	}
	for name, mut := range map[string]func(*Spec){
		"on a direct listener": func(s *Spec) { s.Listeners[0].UpstreamSource = "10.0.1.170" },
		"wrong family":         func(s *Spec) { s.Listeners[2].UpstreamSource = "2a02::1" },
		"loopback":             func(s *Spec) { s.Listeners[2].UpstreamSource = "127.0.0.1" },
		"not an ip":            func(s *Spec) { s.Listeners[2].UpstreamSource = "director" },
	} {
		s := okSpec()
		mut(s)
		if err := s.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Withdrawing a trusted network must cut off a client that is already connected: the policy is checked per
// request, not only when the connection is accepted. The client below keeps its connection alive on purpose.
func TestNarrowingTheTrustedNetworksCutsOffAnEstablishedConnection(t *testing.T) {
	up, hits := fakeAdGuard(t)
	p := freePort(t, "tcp4", "127.0.0.1")
	s := testServer()
	defer s.Close()
	if err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{direct("lan", "127.0.0.1", p, up, "127.0.0.0/8")}}); err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{DisableKeepAlives: false}
	defer tr.CloseIdleConnections()
	c := &http.Client{Timeout: 3 * time.Second, Transport: tr}
	url := fmt.Sprintf("http://127.0.0.1:%d/login.html", p)
	if code, _, err := get(t, url, c); err != nil || code != 200 {
		t.Fatalf("trusted client refused: %d %v", code, err)
	}
	before := *hits
	if err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{direct("lan", "127.0.0.1", p, up, "10.0.0.0/8")}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := get(t, url, c); err == nil {
		t.Fatal("a client whose network was withdrawn was still answered on its open connection")
	}
	if *hits != before {
		t.Fatalf("the upstream saw %d request(s) after the network was withdrawn", *hits-before)
	}
	// the port was not rebound and widening the policy again works at once
	if err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{direct("lan", "127.0.0.1", p, up, "127.0.0.0/8")}}); err != nil {
		t.Fatal(err)
	}
	if code, _, err := get(t, url, &http.Client{Timeout: 3 * time.Second}); err != nil || code != 200 {
		t.Fatalf("restored policy not honoured: %d %v", code, err)
	}
}
