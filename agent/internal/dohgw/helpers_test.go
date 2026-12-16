package dohgw

import (
	"bytes"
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
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const testName = "dns-test.example.test"

type testPKI struct {
	caPool   *x509.CertPool
	caCert   *x509.Certificate
	caKey    *ecdsa.PrivateKey
	certFile string
	keyFile  string
}

func pemCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func newCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return cert, key
}

func issue(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, names []string, notBefore, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]},
		DNSNames: names, NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	return pemCert(der), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
}

func newPKI(t *testing.T) *testPKI {
	t.Helper()
	ca, caKey := newCA(t)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	c, k := issue(t, ca, caKey, []string{testName}, time.Now().Add(-time.Hour), time.Now().Add(12*time.Hour))
	dir := t.TempDir()
	p := &testPKI{caPool: pool, caCert: ca, caKey: caKey, certFile: filepath.Join(dir, "fullchain.pem"), keyFile: filepath.Join(dir, "privkey.pem")}
	if err := os.WriteFile(p.certFile, c, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.keyFile, k, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

var (
	portsMu   sync.Mutex
	portsUsed = map[int]bool{}
)

// freePort returns a free loopback port that no earlier call in this test binary returned,
// so two ports requested for one configuration can never be the same number.
func freePort(t *testing.T) int {
	t.Helper()
	for i := 0; i < 50; i++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		p := l.Addr().(*net.TCPAddr).Port
		l.Close()
		portsMu.Lock()
		dup := portsUsed[p]
		portsUsed[p] = true
		portsMu.Unlock()
		if !dup {
			return p
		}
	}
	t.Fatal("no unused port")
	return 0
}

// fakeAdGuard is a stand-in for AdGuard Home: DoH on /dns-query and an
// administration surface the gateway must never reach.
type fakeAdGuard struct {
	srv     *httptest.Server
	mu      sync.Mutex
	seen    []http.Header
	paths   []string
	mode    string       // "", "error", "badid", "html", "slow"
	handler http.Handler // when set, replaces the default behaviour
}

func newFakeAdGuard(t *testing.T) *fakeAdGuard {
	t.Helper()
	f := &fakeAdGuard{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		h := f.handler
		f.mu.Unlock()
		if h != nil {
			h.ServeHTTP(w, r)
			return
		}
		var peek []byte
		if r.URL.Path == "/dns-query" && r.Body != nil {
			peek, _ = io.ReadAll(io.LimitReader(r.Body, 65536))
			r.Body = io.NopCloser(bytes.NewReader(peek))
		}
		// The gateway's own readiness self-check asks for the root name; it is not client traffic.
		selfCheck := len(peek) > 12 && peek[12] == 0
		f.mu.Lock()
		if !selfCheck {
			f.seen = append(f.seen, r.Header.Clone())
			f.paths = append(f.paths, r.URL.Path)
		}
		mode := f.mode
		f.mu.Unlock()
		if r.URL.Path != "/dns-query" {
			w.Header().Set("WWW-Authenticate", `Basic realm="AdGuard Home"`)
			w.WriteHeader(401)
			_, _ = io.WriteString(w, "AdGuard Home admin")
			return
		}
		body, _ := io.ReadAll(r.Body)
		switch mode {
		case "error":
			w.WriteHeader(500)
			_, _ = io.WriteString(w, "<html>AdGuard Home admin login</html>")
			return
		case "html":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<html>AdGuard Home</html>")
			return
		case "slow":
			time.Sleep(3 * time.Second)
		}
		resp := append([]byte(nil), body...)
		if len(resp) >= 12 {
			resp[2] |= 0x80 // QR
			if mode == "badid" {
				resp[0] ^= 0xFF
			}
		}
		w.Header().Set("Content-Type", dnsMessageType)
		w.Header().Set("Cache-Control", "max-age=60")
		_, _ = w.Write(resp)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAdGuard) setHandler(h http.Handler) { f.mu.Lock(); f.handler = h; f.mu.Unlock() }
func (f *fakeAdGuard) setMode(m string)          { f.mu.Lock(); f.mode = m; f.mu.Unlock() }
func (f *fakeAdGuard) lastHeaders() http.Header {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.seen) == 0 {
		return nil
	}
	return f.seen[len(f.seen)-1]
}
func (f *fakeAdGuard) requestCount() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.seen) }

type gw struct {
	s      *Server
	addr   string
	pki    *testPKI
	ag     *fakeAdGuard
	cancel context.CancelFunc
	done   chan error
	logs   *bytes.Buffer
	now    *time.Time
	mu     sync.Mutex
}

func (g *gw) clock() time.Time     { g.mu.Lock(); defer g.mu.Unlock(); return *g.now }
func (g *gw) setClock(t time.Time) { g.mu.Lock(); *g.now = t; g.mu.Unlock() }

type gwOpt func(*Config)

// startGateway starts a real gateway on a loopback port and waits until it is ready.
func startGateway(t *testing.T, opts ...gwOpt) *gw {
	t.Helper()
	return startGatewayWith(t, nil, opts...)
}

// startGatewayWith is startGateway with a custom upstream handler (nil keeps the default fake).
func startGatewayWith(t *testing.T, h http.Handler, opts ...gwOpt) *gw {
	t.Helper()
	pki := newPKI(t)
	ag := newFakeAdGuard(t)
	if h != nil {
		ag.setHandler(h)
	}
	port := freePort(t)
	cfg := Config{
		Listen:              []string{fmt.Sprintf("127.0.0.1:%d", port)},
		TLSName:             testName,
		CertFile:            pki.certFile,
		KeyFile:             pki.keyFile,
		Upstream:            ag.srv.URL,
		AdminPorts:          []int{freePort(t)},
		allowLoopbackListen: true,
	}
	for _, o := range opts {
		o(&cfg)
	}
	p, err := cfg.Validate()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	g := &gw{pki: pki, ag: ag, logs: &bytes.Buffer{}, now: &now}
	certs, err := LoadFileCerts(cfg.CertFile, cfg.KeyFile, cfg.TLSName, now, pki.caPool)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(p, Options{Certs: certs, Now: g.clock, ReadyInterval: 100 * time.Millisecond, Logger: log.New(&syncWriter{w: g.logs}, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	g.s, g.addr = s, p.ListenAddrs[0].String()
	ctx, cancel := context.WithCancel(context.Background())
	g.cancel, g.done = cancel, make(chan error, 1)
	// The guard's pinned probe uses the gateway's own leaf.
	go func() { g.done <- s.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-g.done })
	g.waitState(t, "ready")
	return g
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

func (g *gw) waitState(t *testing.T, want string) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if g.s.Status().State == want {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("gateway did not reach %q, status %+v", want, g.s.Status())
}

// client returns an HTTP client that dials the gateway whatever the URL says,
// verifying the certificate for testName against the test CA.
func (g *gw) client(h2 bool) *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", g.addr)
			},
			TLSClientConfig:   &tls.Config{ServerName: testName, RootCAs: g.pki.caPool},
			ForceAttemptHTTP2: h2,
			TLSNextProto:      map[string]func(string, *tls.Conn) http.RoundTripper{},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (g *gw) h2client() *http.Client {
	c := g.client(true)
	c.Transport.(*http.Transport).TLSNextProto = nil // let net/http negotiate h2
	return c
}

// raw sends bytes over a verified TLS connection and returns the response head and body.
func (g *gw) raw(t *testing.T, request string) string {
	t.Helper()
	// A previous request in the same test may still be counted against MaxConnsPerIP while the server
	// finishes closing it, in which case this dial is refused at the handshake (EOF). That is a timing
	// property of the test, not of the limit under test, so retry for a bounded time (2 s). The security
	// assertions are made on the response; a connection that is never accepted still fails the test.
	var conn *tls.Conn
	var err error
	for i := 0; i < 40; i++ {
		conn, err = tls.Dial("tcp", g.addr, &tls.Config{ServerName: testName, RootCAs: g.pki.caPool, NextProtos: []string{"http/1.1"}})
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, request)
	b, _ := io.ReadAll(conn)
	return string(b)
}

func statusLine(resp string) string { return strings.SplitN(resp, "\r\n", 2)[0] }

func query(id int, name string, t *testing.T) []byte {
	t.Helper()
	q, err := BuildQuery(id, name, 1)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func parseAP(s string) (netip.AddrPort, error) { return netip.ParseAddrPort(s) }
