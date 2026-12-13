package dnsprobe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- isolated test PKI: nothing here touches the production trust store ----

const testName = "dns-test.example.test"

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	der  []byte
	pool *x509.CertPool
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	return n
}

func newCA(t *testing.T, cn string) *testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, der: der, pool: pool}
}

type leafOpts struct {
	names     []string
	notBefore time.Time
	notAfter  time.Time
	isCA      bool // issue a CA certificate (an intermediate)
	notACA    bool // an "intermediate" that is not allowed to sign
}

func (ca *testCA) issue(t *testing.T, o leafOpts) (*testCA, []byte) {
	t.Helper()
	if o.notBefore.IsZero() {
		o.notBefore = time.Now().Add(-time.Hour)
	}
	if o.notAfter.IsZero() {
		o.notAfter = time.Now().Add(12 * time.Hour)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: "leaf"}, DNSNames: o.names,
		NotBefore: o.notBefore, NotAfter: o.notAfter, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if o.isCA {
		tpl.IsCA = true
		tpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature
		tpl.Subject = pkix.Name{CommonName: "intermediate"}
	}
	if o.notACA {
		tpl.IsCA = false
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &testCA{cert: cert, key: key, der: der}, der
}

// serverCert returns a server certificate for the leaf, with the chain behind it.
func serverCert(leaf *testCA, chain ...[]byte) tls.Certificate {
	c := tls.Certificate{PrivateKey: leaf.key, Certificate: [][]byte{leaf.der}}
	c.Certificate = append(c.Certificate, chain...)
	return c
}

// tlsFixture starts a DoT-style server. sni records the SNI the client sent.
type tlsFixture struct {
	*fakeTCPDNS
	mu      sync.Mutex
	sni     []string
	version []uint16
	alpn    []string
}

func startTLS(t *testing.T, network, addr string, cfg *tls.Config, handler func(c net.Conn, q []byte)) *tlsFixture {
	t.Helper()
	fx := &tlsFixture{}
	cfg = cfg.Clone()
	inner := cfg.Certificates
	cfg.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		fx.mu.Lock()
		fx.sni = append(fx.sni, h.ServerName)
		fx.mu.Unlock()
		c := cfg.Clone()
		c.GetConfigForClient = nil
		c.Certificates = inner
		return c, nil
	}
	ln := tls.NewListener(listen(t, network, addr), cfg)
	fx.fakeTCPDNS = serve(t, ln, func(c net.Conn, q []byte) {
		st := c.(*tls.Conn).ConnectionState()
		fx.mu.Lock()
		fx.version = append(fx.version, st.Version)
		fx.alpn = append(fx.alpn, st.NegotiatedProtocol)
		fx.mu.Unlock()
		handler(c, q)
	})
	return fx
}

func okCfg(t *testing.T) (*tls.Config, *x509.CertPool) {
	ca := newCA(t, "test root")
	leaf, _ := ca.issue(t, leafOpts{names: []string{testName}})
	return &tls.Config{Certificates: []tls.Certificate{serverCert(leaf)}}, ca.pool
}

func dot(addr, name string, d time.Duration, pool *x509.CertPool) error {
	return probeDoT(addr, name, "example.com.", d, nil, dotOptions{roots: pool})
}

// ---- success paths ---------------------------------------------------------

func TestDoTSucceedsOverIPv4(t *testing.T) {
	cfg, pool := okCfg(t)
	s := startTLS(t, "tcp4", "127.0.0.1:0", cfg, good)
	if err := dot(s.addr(), testName, 2*time.Second, pool); err != nil {
		t.Fatal(err)
	}
}

func TestDoTSucceedsOverIPv6(t *testing.T) {
	cfg, pool := okCfg(t)
	s := startTLS(t, "tcp6", "[::1]:0", cfg, good)
	if err := dot(s.addr(), testName, 2*time.Second, pool); err != nil {
		t.Fatal(err)
	}
}

func TestDoTVersions(t *testing.T) {
	for name, v := range map[string]uint16{"TLS 1.2": tls.VersionTLS12, "TLS 1.3": tls.VersionTLS13} {
		t.Run(name, func(t *testing.T) {
			cfg, pool := okCfg(t)
			cfg.MinVersion, cfg.MaxVersion = v, v
			s := startTLS(t, "tcp4", "127.0.0.1:0", cfg, good)
			if err := dot(s.addr(), testName, 2*time.Second, pool); err != nil {
				t.Fatal(err)
			}
			if len(s.version) != 1 || s.version[0] != v {
				t.Fatalf("negotiated %v, want %#x", s.version, v)
			}
		})
	}
}

func TestDoTUnsupportedVersionIsRefused(t *testing.T) {
	cfg, pool := okCfg(t)
	cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS10, tls.VersionTLS11
	s := startTLS(t, "tcp4", "127.0.0.1:0", cfg, good)
	err := dot(s.addr(), testName, 2*time.Second, pool)
	if err == nil || !strings.Contains(err.Error(), "protocol version") {
		t.Fatalf("a TLS 1.1-only server must be refused as a version problem, got %v", err)
	}
}

// 5: the probe dials an IP, yet the server sees the configured name as SNI and
// the certificate is verified against that name, not against the address.
func TestDoTSNIAndHostnameVerificationWhileDialingAnIP(t *testing.T) {
	cfg, pool := okCfg(t)
	s := startTLS(t, "tcp4", "127.0.0.1:0", cfg, good)
	if err := dot(s.addr(), testName, 2*time.Second, pool); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	sni := append([]string(nil), s.sni...)
	s.mu.Unlock()
	if len(sni) != 1 || sni[0] != testName {
		t.Fatalf("SNI = %v, want [%s]", sni, testName)
	}
	// A name is normalised, so an upper-case configuration still matches.
	if err := dot(s.addr(), strings.ToUpper(testName), 2*time.Second, pool); err != nil {
		t.Fatalf("upper-case name: %v", err)
	}
}

// ---- certificate failures --------------------------------------------------

func TestDoTCertificateFailures(t *testing.T) {
	now := time.Now()
	root := newCA(t, "test root")
	other := newCA(t, "someone else")
	inter, _ := root.issue(t, leafOpts{isCA: true, names: nil})
	notCA, _ := root.issue(t, leafOpts{notACA: true})

	mk := func(name string, signer *testCA, o leafOpts, chain ...[]byte) tls.Certificate {
		leaf, _ := signer.issue(t, o)
		return serverCert(leaf, chain...)
	}
	cases := []struct {
		name string
		cert tls.Certificate
		sni  string
		want string
	}{
		{"wrong hostname in the certificate", mk("", root, leafOpts{names: []string{"other.example.test"}}), testName, "other.example.test"},
		{"probe configured with the wrong name", mk("", root, leafOpts{names: []string{testName}}), "wrong.example.test", "not wrong.example.test"},
		{"expired", mk("", root, leafOpts{names: []string{testName}, notBefore: now.Add(-48 * time.Hour), notAfter: now.Add(-time.Hour)}), testName, "expired"},
		{"not yet valid", mk("", root, leafOpts{names: []string{testName}, notBefore: now.Add(24 * time.Hour), notAfter: now.Add(48 * time.Hour)}), testName, "expired or is not yet valid"},
		{"untrusted authority", mk("", other, leafOpts{names: []string{testName}}), testName, "unknown authority"},
		{"chain missing its intermediate", mk("", inter, leafOpts{names: []string{testName}}), testName, "unknown authority"},
		{"intermediate not allowed to sign", mk("", notCA, leafOpts{names: []string{testName}}, notCA.der), testName, "cannot sign this kind of certificate"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := startTLS(t, "tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{c.cert}}, good)
			err := dot(s.addr(), c.sni, 2*time.Second, root.pool)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error = %v, want one mentioning %q", err, c.want)
			}
			s.ln.Close()
			s.wg.Wait() // server goroutines finished: safe to read the fixture
			if len(s.version) != 0 {
				t.Fatal("the server completed a handshake with a client that must have refused the certificate")
			}
		})
	}
}

func TestDoTValidChainThroughAnIntermediate(t *testing.T) {
	root := newCA(t, "test root")
	inter, _ := root.issue(t, leafOpts{isCA: true})
	leaf, _ := inter.issue(t, leafOpts{names: []string{testName}})
	s := startTLS(t, "tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{serverCert(leaf, inter.der)}}, good)
	if err := dot(s.addr(), testName, 2*time.Second, root.pool); err != nil {
		t.Fatalf("a complete chain must verify: %v", err)
	}
}

// The probe must never verify against anything but the roots it was given, and
// by default that is the system store, which does not contain a test CA.
func TestDoTDefaultTrustStoreRejectsATestCA(t *testing.T) {
	cfg, _ := okCfg(t)
	s := startTLS(t, "tcp4", "127.0.0.1:0", cfg, good)
	err := ProbeDoT(s.addr(), testName, "example.com.", 2*time.Second, nil)
	if err == nil || !strings.Contains(err.Error(), "unknown authority") {
		t.Fatalf("production trust must reject a test CA, got %v", err)
	}
}

// ---- transport failures ----------------------------------------------------

func TestDoTHandshakeTimeout(t *testing.T) {
	ln := listen(t, "tcp4", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			time.Sleep(2 * time.Second)
			c.Close()
		}
	}()
	start := time.Now()
	if err := dot(ln.Addr().String(), testName, 400*time.Millisecond, nil); err == nil {
		t.Fatal("a server that never answers the ClientHello passed")
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("took %v with a 400ms deadline", d)
	}
}

// 13 and 22: a plaintext listener on the DoT port fails, and the probe never
// sends a DNS query in the clear: the only bytes it sent were a TLS ClientHello.
func TestDoTPlaintextServerAndNoPlaintextFallback(t *testing.T) {
	ln := listen(t, "tcp4", "127.0.0.1:0")
	defer ln.Close()
	var mu sync.Mutex
	var first []byte
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(time.Second))
				buf := make([]byte, 64)
				n, _ := c.Read(buf)
				mu.Lock()
				if first == nil {
					first = append([]byte(nil), buf[:n]...)
				}
				mu.Unlock()
				_, _ = c.Write([]byte("\x00\x20not tls, maybe a dns server saying hi"))
			}()
		}
	}()
	if err := dot(ln.Addr().String(), testName, time.Second, nil); err == nil {
		t.Fatal("a plaintext server passed as DoT")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(first) < 3 || first[0] != 0x16 || first[1] != 0x03 {
		t.Fatalf("the first bytes on the wire were % x, not a TLS handshake record: a plaintext query was sent", first)
	}
}

func TestDoTTLSWithoutADNSResponse(t *testing.T) {
	cfg, pool := okCfg(t)
	cases := map[string]func(c net.Conn, q []byte){
		"silent":       func(c net.Conn, q []byte) { time.Sleep(1500 * time.Millisecond) },
		"closes":       func(c net.Conn, q []byte) {},
		"sends HTTP":   func(c net.Conn, q []byte) { _, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n")) },
		"prefix only":  func(c net.Conn, q []byte) { _, _ = c.Write([]byte{0x00}) },
		"zero length":  func(c net.Conn, q []byte) { _, _ = c.Write([]byte{0, 0}) },
		"below header": func(c net.Conn, q []byte) { _, _ = c.Write([]byte{0, 5, 1, 2, 3, 4, 5}) },
		"truncated body": func(c net.Conn, q []byte) {
			r := reply(q, nil)
			send(c, r) // a full frame...
		},
	}
	delete(cases, "truncated body")
	cases["truncated body"] = func(c net.Conn, q []byte) {
		r := reply(q, nil)
		_, _ = c.Write(append([]byte{0, byte(len(r) + 100)}, r...)) // announces more than it sends, then closes
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			s := startTLS(t, "tcp4", "127.0.0.1:0", cfg, h)
			start := time.Now()
			if err := dot(s.addr(), testName, 400*time.Millisecond, pool); err == nil {
				t.Fatal("a TLS server without a valid DNS answer passed")
			}
			if time.Since(start) > time.Second {
				t.Fatalf("took %v with a 400ms timeout", time.Since(start))
			}
		})
	}
}

func TestDoTResponseValidation(t *testing.T) {
	cfg, pool := okCfg(t)
	cases := []struct {
		name   string
		mutate func(r []byte) []byte
		want   string
	}{
		{"wrong transaction id", func(r []byte) []byte { r[0] ^= 0xff; return r }, "transaction ID"},
		{"QR not set", func(r []byte) []byte { r[2] &^= 0x80; return r }, "QR"},
		{"truncated flag", func(r []byte) []byte { r[2] |= 0x02; return r }, "TC"},
		{"wrong opcode", func(r []byte) []byte { r[2] |= 0x28; return r }, "opcode"},
		{"different question", func(r []byte) []byte { r[13] = 'z'; return r }, "question"},
		{"two questions", func(r []byte) []byte { r[5] = 2; return r }, "questions"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := startTLS(t, "tcp4", "127.0.0.1:0", cfg, func(co net.Conn, q []byte) { send(co, reply(q, c.mutate)) })
			err := dot(s.addr(), testName, time.Second, pool)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error = %v, want one mentioning %q", err, c.want)
			}
		})
	}
}

// 21: the same response-code policy as UDP and TCP. A valid SERVFAIL or REFUSED
// proves the transport and the DNS framing, not recursive resolution.
func TestDoTResponseCodePolicyMatchesUDPAndTCP(t *testing.T) {
	cfg, pool := okCfg(t)
	for _, rcode := range []byte{0, 2, 3, 5} {
		s := startTLS(t, "tcp4", "127.0.0.1:0", cfg, func(c net.Conn, q []byte) {
			send(c, reply(q, func(r []byte) []byte { r[3] = 0x80 | rcode; return r }))
		})
		if err := dot(s.addr(), testName, time.Second, pool); err != nil {
			t.Fatalf("rcode %d: %v", rcode, err)
		}
	}
}

func TestDoTFragmentedFramesAndTrickle(t *testing.T) {
	cfg, pool := okCfg(t)
	s := startTLS(t, "tcp4", "127.0.0.1:0", cfg, func(c net.Conn, q []byte) {
		r := reply(q, nil)
		frame := append([]byte{byte(len(r) >> 8), byte(len(r))}, r...)
		for i := range frame { // one TLS record per byte
			if _, err := c.Write(frame[i : i+1]); err != nil {
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
	})
	if err := dot(s.addr(), testName, 3*time.Second, pool); err != nil {
		t.Fatalf("a correct but fragmented response must pass: %v", err)
	}
	slow := startTLS(t, "tcp4", "127.0.0.1:0", cfg, func(c net.Conn, q []byte) {
		for i := 0; i < 100; i++ {
			if _, err := c.Write([]byte{0x01}); err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	})
	start := time.Now()
	if err := dot(slow.addr(), testName, 500*time.Millisecond, pool); err == nil {
		t.Fatal("expected a timeout")
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("a trickle held the probe %v past a 500ms deadline", d)
	}
}

// ---- ALPN ------------------------------------------------------------------

// A Go server that lists only h2 and http/1.1 (how a TLS config shared with an
// HTTPS listener usually looks) must still pass: the probe offers no ALPN.
func TestDoTAbsentALPNInteroperatesWithAServerThatListsOtherProtocols(t *testing.T) {
	cfg, pool := okCfg(t)
	cfg.NextProtos = []string{"h2", "http/1.1"}
	s := startTLS(t, "tcp4", "127.0.0.1:0", cfg, good)
	if err := dot(s.addr(), testName, 2*time.Second, pool); err != nil {
		t.Fatalf("absent ALPN must be accepted: %v", err)
	}
	if s.alpn[0] != "" {
		t.Fatalf("negotiated %q, want none", s.alpn[0])
	}
	// The reason the probe does not offer "dot": such a server refuses it.
	c, err := tls.Dial("tcp", s.addr(), &tls.Config{ServerName: testName, RootCAs: pool, NextProtos: []string{ALPNDoT}})
	if err == nil {
		c.Close()
		t.Fatal("expected the server to refuse an ALPN it does not list; the rationale in dot.go no longer holds")
	}
}

func TestDoTALPNPolicy(t *testing.T) {
	for _, ok := range []string{"", "dot"} {
		if err := checkALPN(ok); err != nil {
			t.Fatalf("%q must be accepted: %v", ok, err)
		}
	}
	for _, bad := range []string{"h2", "http/1.1", "doq", "dq", "DOT", "xfr"} {
		if err := checkALPN(bad); err == nil || !strings.Contains(err.Error(), "incompatible ALPN") {
			t.Fatalf("%q must be refused as incompatible, got %v", bad, err)
		}
	}
}

// ---- cleanup, addressing, names -------------------------------------------

func TestDoTConnectionIsClosedOnEveryPath(t *testing.T) {
	cfg, pool := okCfg(t)
	handlers := map[string]func(c net.Conn, q []byte){
		"success": good,
		"bad id":  func(c net.Conn, q []byte) { send(c, reply(q, func(r []byte) []byte { r[0] ^= 1; return r })) },
		"silent":  func(c net.Conn, q []byte) { time.Sleep(700 * time.Millisecond) },
	}
	for name, h := range handlers {
		t.Run(name, func(t *testing.T) {
			s := startTLS(t, "tcp4", "127.0.0.1:0", cfg, h)
			_ = dot(s.addr(), testName, 300*time.Millisecond, pool)
			s.ln.Close()
			s.wg.Wait()
			s.fakeTCPDNS.mu.Lock()
			defer s.fakeTCPDNS.mu.Unlock()
			if s.accepted != 1 || s.closedByClient != 1 {
				t.Fatalf("accepted %d, closed by the probe %d: the connection was left open", s.accepted, s.closedByClient)
			}
		})
	}
	// A failed handshake closes the raw connection too: the server sees EOF.
	ln := listen(t, "tcp4", "127.0.0.1:0")
	defer ln.Close()
	closed := make(chan bool, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 4096)
		_, _ = c.Read(buf) // ClientHello
		_, _ = c.Write([]byte("garbage, not a TLS record"))
		for {
			if _, err := c.Read(buf); err != nil {
				closed <- err == io.EOF
				return
			}
		}
	}()
	_ = dot(ln.Addr().String(), testName, time.Second, nil)
	if !<-closed {
		t.Fatal("the connection of a failed handshake was not closed")
	}
}

func TestDoTNeedsAnIPAddressNotAName(t *testing.T) {
	for _, addr := range []string{"localhost:853", "dns.example.test:853", "853", ""} {
		if err := dot(addr, testName, time.Second, nil); err == nil {
			t.Fatalf("%q must be refused: the probe never resolves names", addr)
		}
	}
}

func TestDoTUsesSourceAvoidanceLikeTheOtherProbes(t *testing.T) {
	cfg, pool := okCfg(t)
	s := startTLS(t, "tcp4", "127.0.0.1:0", cfg, good)
	if err := probeDoT(s.addr(), testName, "", time.Second, []net.IP{net.ParseIP("2001:db8::166")}, dotOptions{roots: pool}); err != nil {
		t.Fatal(err)
	}
	// Same helper as TCP: it picks a non-VIP address on the target's network, or leaves it to the kernel.
	if got := sourceAvoiding("[2001:db8::26]:853", nil); got != nil {
		t.Fatal("nothing to avoid, nothing to choose")
	}
	cfg6, pool6 := okCfg(t)
	s6 := startTLS(t, "tcp6", "[::1]:0", cfg6, good)
	if err := probeDoT(s6.addr(), testName, "", time.Second, []net.IP{net.ParseIP("2001:db8::166")}, dotOptions{roots: pool6}); err != nil {
		t.Fatal(err)
	}
}

func TestValidTLSName(t *testing.T) {
	good := map[string]string{
		"dns-test.fournine.cloud": "dns-test.fournine.cloud",
		"DNS.Example.COM":         "dns.example.com",
		"a":                       "a",
		"xn--bcher-kva.example":   "xn--bcher-kva.example",
		"1.example.com":           "1.example.com",
	}
	for in, want := range good {
		if got, err := ValidTLSName(in); err != nil || got != want {
			t.Fatalf("ValidTLSName(%q) = %q, %v", in, got, err)
		}
	}
	bad := []string{
		"", " ", "dns.example.com ", " dns.example.com", "dns example.com", "dns.example.com.", "*.example.com",
		"1.2.3.4", "2001:db8::1", "[2001:db8::1]", "dns.example.com:853", "-bad.example.com", "bad-.example.com",
		"a..b", ".example.com", "dns_test.example.com", "dns.example.com\n", "dns.example.com\"", "dns.example.com'",
		"dns.example.com;rm -rf /", "dns.example.com`id`", "dns.example.com$(id)", "dns.example.com|x", "dns.example.com&x",
		"dns.example.com\\", "dns.example.com#", "dns.example.com%00", "dns/example.com", "déjà.example.com",
		strings.Repeat("a", 64) + ".example.com", strings.Repeat("a.", 130) + "com",
	}
	for _, in := range bad {
		if got, err := ValidTLSName(in); err == nil {
			t.Fatalf("ValidTLSName(%q) accepted as %q", in, got)
		}
	}
}

func TestProtoParsingKnowsDoTButNotTheRest(t *testing.T) {
	if p, err := ParseProto("DoT"); err != nil || p != DoT {
		t.Fatalf("dot: %q %v", p, err)
	}
	for _, bad := range []string{"doh", "doq", "tls", "quic", "https"} {
		if _, err := ParseProto(bad); err == nil {
			t.Fatalf("%q must stay refused", bad)
		}
	}
	// ProbeProto never runs a DoT probe without a name: no accidental plaintext check.
	if err := ProbeProto("dot", "127.0.0.1:853", "", time.Second, nil); err == nil || !strings.Contains(err.Error(), "TLS name") {
		t.Fatalf("got %v", err)
	}
}
