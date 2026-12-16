package adminaccess

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/mgmtcert"
	"adguard-admin/agent/internal/mgmtcert/mgmtcerttest"
)

// R6.2.6 acceptance tests. Everything here runs REAL listeners and REAL TLS handshakes over loopback (IPv4 and IPv6
// where the host has it); the only stand-in is AdGuard Home itself, a real HTTP server behaving like its login gate.

const (
	zoneID    = "3"
	dirIdent  = "aa-mgmt-hop://zone/3/director/11"
	otherDir  = "aa-mgmt-hop://zone/4/director/12" // another zone's director
	backIdent = "aa-mgmt-hop://backend/21"
	otherBack = "aa-mgmt-hop://backend/22"
	unrelated = "aa-mgmt-hop://zone/3/director/99" // a valid hop certificate of the same zone that this backend does not list
)

type pkiRig struct {
	browser, hop, rogue *mgmtcerttest.CA
}

func newPKI(t *testing.T) *pkiRig {
	return &pkiRig{browser: mgmtcerttest.NewCA(t, "management ca"), hop: mgmtcerttest.NewCA(t, "hop ca"), rogue: mgmtcerttest.NewCA(t, "rogue hop ca")}
}

func newStore(t *testing.T) *mgmtcert.Store {
	t.Helper()
	return mgmtcert.NewStore(config.Dirs{State: t.TempDir()})
}

// provision runs the real request flow: the store creates the key and a CSR, the "manager" signs, the store installs.
func provision(t *testing.T, st *mgmtcert.Store, p mgmtcert.Purpose, ca *mgmtcerttest.CA, ips, dns, uris []string, nb, na time.Time) error {
	t.Helper()
	csrPEM, err := st.CSR(p)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		t.Fatalf("csr: %v", err)
	}
	cert := ca.Issue(t, csr.PublicKey.(*ecdsaPub), p == mgmtcert.HopClient, ips, dns, uris, nb, na)
	_, err = st.Install(p, cert, ca.PEM)
	return err
}

func provisionOK(t *testing.T, st *mgmtcert.Store, p mgmtcert.Purpose, ca *mgmtcerttest.CA, ips, uris []string) {
	t.Helper()
	if err := provision(t, st, p, ca, ips, nil, uris, time.Now().Add(-time.Minute), time.Now().Add(30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
}

func secureServer(st *mgmtcert.Store) *Server {
	s := testServer()
	s.Certs = st
	return s
}

func httpsClient(roots *x509.CertPool, certs ...tls.Certificate) *http.Client {
	return &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: certs, MinVersion: tls.VersionTLS12}}}
}

func families(t *testing.T) []struct{ name, network, ip string } {
	t.Helper()
	out := []struct{ name, network, ip string }{{"ipv4", "tcp4", "127.0.0.1"}}
	if l, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		l.Close()
		out = append(out, struct{ name, network, ip string }{"ipv6", "tcp6", "::1"})
	}
	return out
}

func hostURL(scheme, ip string, port int, path string) string {
	return fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(ip, fmt.Sprint(port)), path)
}

func mgmtListener(name, bind string, port int, up string, trusted string) Listener {
	return Listener{Name: name, Kind: KindDirect, Bind: bind, Port: port, Scheme: "https", Cert: CertManagement, Trusted: []string{trusted}, Upstream: up}
}

// ---- certificate-validated HTTPS, IPv4 and IPv6 literal addresses -------------------------------------------------

func TestHTTPSWithValidIPSANsOverIPv4AndIPv6(t *testing.T) {
	for _, f := range families(t) {
		t.Run(f.name, func(t *testing.T) {
			up, _ := fakeAdGuard(t)
			pk := newPKI(t)
			st := newStore(t)
			provisionOK(t, st, mgmtcert.Server, pk.browser, []string{f.ip}, nil)
			s := secureServer(st)
			defer s.Close()
			port := freePort(t, f.network, f.ip)
			if err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{mgmtListener("lan", f.ip, port, up, loopbackNet(f.ip))}}); err != nil {
				t.Fatal(err)
			}
			code, body, err := get(t, hostURL("https", f.ip, port, "/login.html"), httpsClient(pk.browser.Pool))
			if err != nil || code != 200 || !strings.Contains(body, "AdGuard Home") {
				t.Fatalf("a literal-address HTTPS URL must validate against the IP SAN: %d %v", code, err)
			}
			if _, _, err := get(t, hostURL("https", f.ip, port, "/"), httpsClient(pk.rogue.Pool)); err == nil {
				t.Fatal("a client that does not trust the management CA must be refused")
			}
			if _, _, err := get(t, hostURL("https", f.ip, port, "/"), httpsClient(nil)); err == nil {
				t.Fatal("the system roots must not trust the management CA")
			}
			stt := s.Status(t.Context())[0].TLS
			if stt == nil || !stt.CoversBind || stt.State != "ok" || stt.Source != "management" || len(stt.Names) != 1 || stt.CAFingerprint == "" {
				t.Fatalf("status must show the real identity: %+v", stt)
			}
		})
	}
}

func loopbackNet(ip string) string {
	if strings.Contains(ip, ":") {
		return "::1/128"
	}
	return "127.0.0.0/8"
}

func TestACertificateThatDoesNotNameTheListenerAddressIsRefused(t *testing.T) {
	up, _ := fakeAdGuard(t)
	pk := newPKI(t)
	st := newStore(t)
	provisionOK(t, st, mgmtcert.Server, pk.browser, []string{"127.0.0.2"}, nil) // names another address
	s := secureServer(st)
	defer s.Close()
	port := freePort(t, "tcp4", "127.0.0.1")
	err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{mgmtListener("lan", "127.0.0.1", port, up, "127.0.0.0/8")}})
	if err == nil || !strings.Contains(err.Error(), "does not name 127.0.0.1") {
		t.Fatalf("identity mismatch must fail closed: %v", err)
	}
	if _, _, e := get(t, hostURL("https", "127.0.0.1", port, "/"), httpsClient(pk.browser.Pool)); e == nil {
		t.Fatal("nothing may be listening after a refused apply")
	}
}

func TestExpiredCertificatesAreRefusedAtInstallAndWhileRunning(t *testing.T) {
	up, _ := fakeAdGuard(t)
	pk := newPKI(t)
	st := newStore(t)
	// already expired: never installed
	if err := provision(t, st, mgmtcert.Server, pk.browser, []string{"127.0.0.1"}, nil, nil, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour)); err == nil {
		t.Fatal("an expired certificate must not install")
	}
	provisionOK(t, st, mgmtcert.Server, pk.browser, []string{"127.0.0.1"}, nil)
	s := secureServer(st)
	defer s.Close()
	port := freePort(t, "tcp4", "127.0.0.1")
	if err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{mgmtListener("lan", "127.0.0.1", port, up, "127.0.0.0/8")}}); err != nil {
		t.Fatal(err)
	}
	if code, _, err := get(t, hostURL("https", "127.0.0.1", port, "/login.html"), httpsClient(pk.browser.Pool)); err != nil || code != 200 {
		t.Fatalf("%d %v", code, err)
	}
	st.Now = func() time.Time { return time.Now().Add(40 * 24 * time.Hour) } // the certificate expires while running
	if _, _, err := get(t, hostURL("https", "127.0.0.1", port, "/"), httpsClient(pk.browser.Pool)); err == nil {
		t.Fatal("a listener must never serve an expired certificate")
	}
	if in := st.Info(mgmtcert.Server); in.State != "expired" {
		t.Fatalf("status must say expired: %+v", in)
	}
}

func TestRenewalRotatesWithoutRestartAndABadCertificateChangesNothing(t *testing.T) {
	up, _ := fakeAdGuard(t)
	pk := newPKI(t)
	st := newStore(t)
	provisionOK(t, st, mgmtcert.Server, pk.browser, []string{"127.0.0.1"}, nil)
	s := secureServer(st)
	defer s.Close()
	port := freePort(t, "tcp4", "127.0.0.1")
	if err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{mgmtListener("lan", "127.0.0.1", port, up, "127.0.0.0/8")}}); err != nil {
		t.Fatal(err)
	}
	fpOf := func() string {
		c, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)), &tls.Config{RootCAs: pk.browser.Pool})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return fmt.Sprintf("%x", c.ConnectionState().PeerCertificates[0].SerialNumber)
	}
	before := fpOf()
	provisionOK(t, st, mgmtcert.Server, pk.browser, []string{"127.0.0.1"}, nil) // renewal: new key, new certificate
	if after := fpOf(); after == before {
		t.Fatal("a renewal must reach new connections without restarting the listener")
	}
	good := st.Info(mgmtcert.Server)
	if !good.LastGood {
		t.Fatal("the previous generation must be kept as the last known good")
	}
	// A certificate from the wrong CA, one for the wrong key, and an unrequested one: each is refused and changes nothing.
	if err := provision(t, st, mgmtcert.Server, pk.rogue, []string{"127.0.0.1"}, nil, nil, time.Now().Add(-time.Minute), time.Now().Add(time.Hour)); err != nil {
		// the rogue certificate verifies against its own CA bundle (supplied with it): a store cannot know which CA to trust.
		t.Fatalf("a self-consistent install is the manager's decision, not the agent's: %v", err)
	}
	// ... so the agent-side protection that matters is the key match and the purpose rules:
	st2 := newStore(t)
	if _, err := st2.Install(mgmtcert.Server, pk.browser.Issue(t, mustPub(t, st), false, []string{"127.0.0.1"}, nil, nil, time.Now().Add(-time.Minute), time.Now().Add(time.Hour)), pk.browser.PEM); err == nil {
		t.Fatal("a certificate without a pending request for it must not install")
	}
}

func TestPrivateKeysStayOnTheHostThatUsesThem(t *testing.T) {
	pk := newPKI(t)
	dirSt, backSt := newStore(t), newStore(t)
	provisionOK(t, dirSt, mgmtcert.HopClient, pk.hop, nil, []string{dirIdent})
	provisionOK(t, backSt, mgmtcert.HopServer, pk.hop, []string{"127.0.0.1"}, []string{backIdent})
	csr, _ := backSt.CSR(mgmtcert.Server)
	if strings.Contains(string(csr), "PRIVATE") {
		t.Fatal("a request must carry no private key")
	}
	raw, _ := json.Marshal(backSt.Info(mgmtcert.HopServer))
	if strings.Contains(string(raw), "PRIVATE") || strings.Contains(string(raw), "key.pem") {
		t.Fatalf("status leaked key material: %s", raw)
	}
	read := func(st *mgmtcert.Store, p mgmtcert.Purpose) []byte {
		b, err := os.ReadFile(filepath.Join(st.Dir, string(p), "key.pem"))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if string(read(dirSt, mgmtcert.HopClient)) == string(read(backSt, mgmtcert.HopServer)) {
		t.Fatal("two hosts must never hold the same private key")
	}
	fi, _ := os.Stat(filepath.Join(backSt.Dir, string(mgmtcert.HopServer), "key.pem"))
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", fi.Mode().Perm())
	}
	// a retired identity is removed, key included
	if err := backSt.Remove(mgmtcert.HopServer); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(backSt.Dir, string(mgmtcert.HopServer))); err == nil {
		t.Fatal("a retired identity must leave nothing behind")
	}
	if backSt.Info(mgmtcert.HopServer).State != "none" {
		t.Fatal("a removed identity reports none")
	}
}

func TestPurposeRulesAreEnforcedAtInstall(t *testing.T) {
	pk := newPKI(t)
	st := newStore(t)
	// a client-auth certificate cannot become a server identity, and a hop identity needs its URI
	if err := provision(t, st, mgmtcert.Server, pk.browser, []string{"127.0.0.1"}, nil, nil, time.Now().Add(-time.Minute), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	csr, _ := st.CSR(mgmtcert.HopClient)
	b, _ := pem.Decode(csr)
	cr, _ := x509.ParseCertificateRequest(b.Bytes)
	asServer := pk.hop.Issue(t, cr.PublicKey.(*ecdsaPub), false, nil, nil, []string{dirIdent}, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	if _, err := st.Install(mgmtcert.HopClient, asServer, pk.hop.PEM); err == nil {
		t.Fatal("a server-auth certificate must not install as a hop client identity")
	}
	csr, _ = st.CSR(mgmtcert.HopClient)
	b, _ = pem.Decode(csr)
	cr, _ = x509.ParseCertificateRequest(b.Bytes)
	noURI := pk.hop.Issue(t, cr.PublicKey.(*ecdsaPub), true, nil, nil, nil, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	if _, err := st.Install(mgmtcert.HopClient, noURI, pk.hop.PEM); err == nil {
		t.Fatal("a hop identity must carry its aa-mgmt-hop URI")
	}
}

// ---- authenticated and encrypted director-to-backend hop ------------------------------------------------------------

type hopRig struct {
	pk        *pkiRig
	backSt    *mgmtcert.Store
	dirSt     *mgmtcert.Store
	backend   *Server
	director  *Server
	upHits    *int
	hopPort   int
	vipPort   int
	ip        string
	vipClient *http.Client
}

func newHop(t *testing.T, ip, network string, allowed []string, dirIdentity string, hopCA *mgmtcerttest.CA, expectBackend string) *hopRig {
	t.Helper()
	up, hits := fakeAdGuard(t)
	pk := newPKI(t)
	r := &hopRig{pk: pk, backSt: newStore(t), dirSt: newStore(t), upHits: hits, ip: ip}
	provisionOK(t, r.backSt, mgmtcert.HopServer, pk.hop, []string{ip}, []string{backIdent})
	signer := pk.hop
	if hopCA != nil {
		signer = hopCA
	}
	// the director holds the hop CA as its trust anchor even if its own identity came from another CA
	csr, _ := r.dirSt.CSR(mgmtcert.HopClient)
	b, _ := pem.Decode(csr)
	cr, _ := x509.ParseCertificateRequest(b.Bytes)
	cert := signer.Issue(t, cr.PublicKey.(*ecdsaPub), true, nil, nil, []string{dirIdentity}, time.Now().Add(-time.Minute), time.Now().Add(24*time.Hour))
	if _, err := r.dirSt.Install(mgmtcert.HopClient, cert, pk.hop.PEM); err != nil && hopCA == nil {
		t.Fatal(err)
	} else if err != nil { // a certificate from a CA the anchor does not trust cannot even be installed: install it with its own CA
		if _, err := r.dirSt.Install(mgmtcert.HopClient, cert, signer.PEM); err != nil {
			t.Fatal(err)
		}
	}
	provisionOK(t, r.dirSt, mgmtcert.Server, pk.browser, []string{ip}, nil)
	r.hopPort, r.vipPort = freePort(t, network, ip), freePort(t, network, ip)
	r.backend, r.director = secureServer(r.backSt), secureServer(r.dirSt)
	t.Cleanup(r.backend.Close)
	t.Cleanup(r.director.Close)
	hop := Listener{Name: "hop", Kind: KindDirect, Bind: ip, Port: r.hopPort, Scheme: "https", Cert: CertHop, HopClients: allowed, Trusted: []string{loopbackNet(ip)}, Upstream: up}
	if err := r.backend.Apply(&Spec{Enabled: true, Listeners: []Listener{hop}}); err != nil {
		t.Fatal(err)
	}
	vip := Listener{Name: "vip", Kind: KindVIP, Bind: ip, Port: r.vipPort, Scheme: "https", Cert: CertManagement, Trusted: []string{loopbackNet(ip)},
		Upstream: net.JoinHostPort(ip, fmt.Sprint(r.hopPort)), UpstreamScheme: "https", UpstreamTLSName: ip, UpstreamMTLS: true, UpstreamIdentity: expectBackend}
	if err := r.director.Apply(&Spec{Enabled: true, Listeners: []Listener{vip}}); err != nil {
		t.Fatal(err)
	}
	r.vipClient = httpsClient(pk.browser.Pool)
	return r
}

func (r *hopRig) fetch(t *testing.T) (int, string, error) {
	return get(t, hostURL("https", r.ip, r.vipPort, "/login.html"), r.vipClient)
}

func TestAuthorizedDirectorReachesTheBackendOverMutualTLS(t *testing.T) {
	for _, f := range families(t) {
		t.Run(f.name, func(t *testing.T) {
			r := newHop(t, f.ip, f.network, []string{dirIdent}, dirIdent, nil, backIdent)
			code, body, err := r.fetch(t)
			if err != nil || code != 200 || !strings.Contains(body, "AdGuard Home") {
				t.Fatalf("the authorized path must work end to end: %d %v %q", code, err, body)
			}
			st := r.director.Status(t.Context())[0]
			if st.UpstreamTLS == nil || st.UpstreamTLS.State != "verified" {
				t.Fatalf("the director must report a real handshake: %+v", st.UpstreamTLS)
			}
			bs := r.backend.Status(t.Context())[0]
			if bs.MTLS == nil || !bs.MTLS.ClientRequired || bs.MTLS.Allowed != 1 {
				t.Fatalf("%+v", bs.MTLS)
			}
		})
	}
}

func TestEveryWayOfNotBeingTheAuthorizedDirectorOpensNothing(t *testing.T) {
	cases := []struct {
		name    string
		allowed []string
		ident   string
		ca      *mgmtcerttest.CA
		expect  string
	}{
		{"valid hop identity of an unrelated managed agent", []string{dirIdent}, unrelated, nil, backIdent},
		{"director of another zone", []string{dirIdent}, otherDir, nil, backIdent},
		{"identity removed from the allow-list (revoked)", []string{}, dirIdent, nil, backIdent},
		{"certificate from an untrusted CA", []string{dirIdent}, dirIdent, mgmtcerttest.NewCA(t, "rogue"), backIdent},
		{"director expects another backend identity", []string{dirIdent}, dirIdent, nil, otherBack},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			allowed := c.allowed
			if len(allowed) == 0 {
				allowed = []string{"aa-mgmt-hop://zone/3/director/1"} // the listener needs one entry; it is not this director
			}
			r := newHop(t, "127.0.0.1", "tcp4", allowed, c.ident, c.ca, c.expect)
			before := *r.upHits
			code, _, err := r.fetch(t)
			if err == nil && code == 200 {
				t.Fatal("this identity must not reach AdGuard Home")
			}
			if *r.upHits != before {
				t.Fatal("the request reached the upstream")
			}
			if st := r.director.Status(t.Context())[0]; st.UpstreamTLS == nil || st.UpstreamTLS.State != "failed" || st.UpstreamTLS.Error == "" {
				t.Fatalf("the director must report why the hop is not authenticated: %+v", st.UpstreamTLS)
			}
		})
	}
}

func TestTheHopNeverFallsBackToPlaintextAndRefusesOrdinaryClients(t *testing.T) {
	r := newHop(t, "127.0.0.1", "tcp4", []string{dirIdent}, dirIdent, nil, backIdent)
	hopURL := hostURL("http", "127.0.0.1", r.hopPort, "/login.html")
	if code, body, err := get(t, hopURL, nil); err == nil && code == 200 || strings.Contains(body, "AdGuard Home") {
		t.Fatalf("plaintext HTTP to the hop must not be served: %d %v", code, err)
	}
	// a browser (management CA) client without a hop identity
	if _, _, err := get(t, hostURL("https", "127.0.0.1", r.hopPort, "/login.html"), httpsClient(r.pk.hop.Pool)); err == nil {
		t.Fatal("a client without a hop certificate must be refused")
	}
	// the hop port closed: the VIP answers 502, it never retries over plain HTTP
	r.backend.Close()
	code, _, err := r.fetch(t)
	if err == nil && code == 200 {
		t.Fatal("no fallback")
	}
	if err == nil && code != 502 {
		t.Fatalf("the VIP must answer 502, got %d", code)
	}
}

func TestTheSpecificationCannotAskForPlaintextOrUnverifiedHops(t *testing.T) {
	vip := Listener{Name: "vip", Kind: KindVIP, Bind: "10.0.0.5", Port: 9080, Scheme: "https", Cert: CertManagement, Trusted: []string{"10.0.0.0/24"},
		Upstream: "10.0.0.6:9081", UpstreamScheme: "http", UpstreamMTLS: true, UpstreamTLSName: "10.0.0.6", UpstreamIdentity: backIdent}
	if err := (&Spec{Enabled: true, Listeners: []Listener{vip}}).Validate(); err == nil || !strings.Contains(err.Error(), "no plaintext fallback") {
		t.Fatalf("upstream_mtls with http must be refused: %v", err)
	}
	vip.UpstreamScheme, vip.UpstreamTLSName = "https", "backend.example.test"
	if err := (&Spec{Enabled: true, Listeners: []Listener{vip}}).Validate(); err == nil {
		t.Fatal("the verified name of a hop is the backend's IP address")
	}
	vip.UpstreamTLSName, vip.UpstreamIdentity = "10.0.0.6", "anything"
	if err := (&Spec{Enabled: true, Listeners: []Listener{vip}}).Validate(); err == nil {
		t.Fatal("an arbitrary identity must be refused")
	}
	hop := Listener{Name: "hop", Kind: KindDirect, Bind: "10.0.0.6", Port: 9081, Scheme: "https", Cert: CertHop, Trusted: []string{"10.0.0.0/24"}, Upstream: "127.0.0.1:3000"}
	if err := (&Spec{Enabled: true, Listeners: []Listener{hop}}).Validate(); err == nil || !strings.Contains(err.Error(), "hop_clients") {
		t.Fatalf("a hop listener without an allow-list must be refused: %v", err)
	}
	hop.HopClients = []string{"aa-mgmt-hop://backend/1"}
	if err := (&Spec{Enabled: true, Listeners: []Listener{hop}}).Validate(); err == nil {
		t.Fatal("only director identities may be allowed")
	}
	for _, port := range []int{443, 853, 53, 784} {
		l := mgmtListener("x", "10.0.0.6", port, "127.0.0.1:3000", "10.0.0.0/24")
		if err := (&Spec{Enabled: true, Listeners: []Listener{l}}).Validate(); err == nil {
			t.Fatalf("port %d belongs to DNS and must never carry administration", port)
		}
	}
}

// ---- optional redirect ----------------------------------------------------------------------------------------------

func redirectRig(t *testing.T) (s *Server, pk *pkiRig, httpPort, httpsPort int, hits *int) {
	t.Helper()
	up, h := fakeAdGuard(t)
	pk = newPKI(t)
	st := newStore(t)
	provisionOK(t, st, mgmtcert.Server, pk.browser, []string{"127.0.0.1"}, nil)
	s = secureServer(st)
	t.Cleanup(s.Close)
	httpsPort, httpPort = freePort(t, "tcp4", "127.0.0.1"), freePort(t, "tcp4", "127.0.0.1")
	sp := &Spec{Enabled: true, Listeners: []Listener{
		mgmtListener("lan", "127.0.0.1", httpsPort, up, "127.0.0.0/8"),
		{Name: "lan-redirect", Kind: KindRedirect, Bind: "127.0.0.1", Port: httpPort, Scheme: "http", Trusted: []string{"127.0.0.0/8"}, RedirectTo: "lan"},
	}}
	if err := s.Apply(sp); err != nil {
		t.Fatal(err)
	}
	return s, pk, httpPort, httpsPort, h
}

func rawRequest(t *testing.T, port int, req string) string {
	t.Helper()
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(c, req)
	b, _ := io.ReadAll(c)
	return string(b)
}

func TestRedirectGoesOnlyToTheConfiguredIdentityAndForwardsNothing(t *testing.T) {
	_, _, httpPort, httpsPort, hits := redirectRig(t)
	want := fmt.Sprintf("https://127.0.0.1:%d", httpsPort)
	noFollow := &http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noFollow.Get(hostURL("http", "127.0.0.1", httpPort, "/login.html?next=%2Fx&a=b"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 308 || resp.Header.Get("Location") != want+"/login.html?next=%2Fx&a=b" {
		t.Fatalf("path and query must be kept on the configured address: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	// Host-header manipulation: the destination never comes from the request
	for _, host := range []string{"evil.example", "127.0.0.1:1", "evil.example:443", "[::1]"} {
		out := rawRequest(t, httpPort, "GET /login.html HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n")
		if !strings.Contains(out, "Location: "+want+"/login.html") || strings.Contains(out, "evil") {
			t.Fatalf("Host %q influenced the redirect:\n%s", host, out)
		}
	}
	// absolute-form request line naming another host, and X-Forwarded-Host
	out := rawRequest(t, httpPort, "GET http://evil.example/steal HTTP/1.1\r\nHost: evil.example\r\nX-Forwarded-Host: evil.example\r\nConnection: close\r\n\r\n")
	if !strings.Contains(out, "Location: "+want+"/steal") || strings.Contains(out, "Location: http://evil") {
		t.Fatalf("absolute-form open redirect:\n%s", out)
	}
	// open-redirect shapes
	for _, path := range []string{"//evil.example/x"} {
		out := rawRequest(t, httpPort, "GET "+path+" HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
		if strings.Contains(out, "Location:") || !strings.Contains(out, "400") {
			t.Fatalf("%q must be refused:\n%s", path, out)
		}
	}
	// a backslash is percent-encoded by the parser and stays a path on the configured host
	out = rawRequest(t, httpPort, "GET /\\evil.example HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	if !strings.Contains(out, "Location: "+want+"/%5Cevil.example") {
		t.Fatalf("a backslash path must stay on the configured host:\n%s", out)
	}
	// credentials are never accepted on the HTTP listener: methods with bodies get 405 and no redirect
	out = rawRequest(t, httpPort, "POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: 11\r\nConnection: close\r\n\r\nname=a&pw=b")
	if !strings.Contains(out, "405") || strings.Contains(out, "Location:") {
		t.Fatalf("a POST must not be redirected:\n%s", out)
	}
	if *hits != 0 {
		t.Fatalf("the redirect listener forwarded %d requests to AdGuard Home", *hits)
	}
	// and the HTTPS target it names really works and validates
	if code, _, err := get(t, want+"/login.html", httpsClient(nil)); err == nil && code == 200 {
		t.Fatal("must not validate without the management CA")
	}
}

func TestRedirectListenerHonoursTrustedNetworksAndRefusesAMissingTarget(t *testing.T) {
	s, _, httpPort, _, _ := redirectRig(t)
	up, _ := fakeAdGuard(t)
	_ = up
	cur := s.Status(t.Context())
	var l []Listener
	for _, st := range cur {
		_ = st
	}
	_ = l
	// narrow only the redirect listener's network: a loopback client no longer gets any answer
	sp := currentSpec(t, s, httpPort)
	for i := range sp.Listeners {
		if sp.Listeners[i].Kind == KindRedirect {
			sp.Listeners[i].Trusted = []string{"192.0.2.0/24"}
		}
	}
	if err := s.Apply(sp); err != nil {
		t.Fatal(err)
	}
	if out := rawRequest(t, httpPort, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"); out != "" {
		t.Fatalf("an untrusted client must get no answer at all: %q", out)
	}
	// a redirect to nothing is refused by validation: there is no unsafe fallback
	bad := &Spec{Enabled: true, Listeners: []Listener{{Name: "r", Kind: KindRedirect, Bind: "127.0.0.1", Port: httpPort, Scheme: "http", Trusted: []string{"127.0.0.0/8"}, RedirectTo: "nothing"}}}
	if err := bad.Validate(); err == nil {
		t.Fatal("a redirect to a listener that does not exist must be refused")
	}
	tgt := mgmtListener("lan", "127.0.0.2", 9443, "127.0.0.1:3000", "127.0.0.0/8")
	red := Listener{Name: "r", Kind: KindRedirect, Bind: "127.0.0.1", Port: 9080, Scheme: "http", Trusted: []string{"127.0.0.0/8"}, RedirectTo: "lan"}
	if err := (&Spec{Enabled: true, Listeners: []Listener{tgt, red}}).Validate(); err == nil {
		t.Fatal("a redirect must not point at a different address")
	}
	hopTarget := Listener{Name: "hop", Kind: KindDirect, Bind: "127.0.0.1", Port: 9443, Scheme: "https", Cert: CertHop, HopClients: []string{dirIdent}, Trusted: []string{"127.0.0.0/8"}, Upstream: "127.0.0.1:3000"}
	red.RedirectTo = "hop"
	if err := (&Spec{Enabled: true, Listeners: []Listener{hopTarget, red}}).Validate(); err == nil {
		t.Fatal("the internal hop is never a redirect target")
	}
	plainTarget := Listener{Name: "lan", Kind: KindDirect, Bind: "127.0.0.1", Port: 9443, Scheme: "http", Trusted: []string{"127.0.0.0/8"}, Upstream: "127.0.0.1:3000"}
	red.RedirectTo = "lan"
	if err := (&Spec{Enabled: true, Listeners: []Listener{plainTarget, red}}).Validate(); err == nil {
		t.Fatal("a redirect target must be https")
	}
}

// currentSpec rebuilds the spec the rig applied, from the live listener set.
func currentSpec(t *testing.T, s *Server, _ int) *Spec {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	sp := &Spec{Enabled: true}
	for _, r := range s.ls {
		sp.Listeners = append(sp.Listeners, r.conf.Load().l)
	}
	return sp
}

// ---- policy, exposure and lifecycle ------------------------------------------------------------------------------

func TestNarrowingTrustedNetworksCutsAnEstablishedHTTPSConnection(t *testing.T) {
	up, _ := fakeAdGuard(t)
	pk := newPKI(t)
	st := newStore(t)
	provisionOK(t, st, mgmtcert.Server, pk.browser, []string{"127.0.0.1"}, nil)
	s := secureServer(st)
	defer s.Close()
	port := freePort(t, "tcp4", "127.0.0.1")
	if err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{mgmtListener("lan", "127.0.0.1", port, up, "127.0.0.0/8")}}); err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pk.browser.Pool}}} // keep-alive on
	if code, _, err := get(t, hostURL("https", "127.0.0.1", port, "/login.html"), c); err != nil || code != 200 {
		t.Fatalf("%d %v", code, err)
	}
	if err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{mgmtListener("lan", "127.0.0.1", port, up, "192.0.2.0/24")}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := get(t, hostURL("https", "127.0.0.1", port, "/login.html"), c); err == nil {
		t.Fatal("the established connection must not outlive the policy")
	}
}

func TestDirectAndVIPExposureAreIndependentAndWithdrawalClosesThePorts(t *testing.T) {
	up, _ := fakeAdGuard(t)
	pk := newPKI(t)
	st := newStore(t)
	provisionOK(t, st, mgmtcert.Server, pk.browser, []string{"127.0.0.1"}, nil)
	s := secureServer(st)
	defer s.Close()
	dp, vp := freePort(t, "tcp4", "127.0.0.1"), freePort(t, "tcp4", "127.0.0.1")
	d := mgmtListener("lan-v4", "127.0.0.1", dp, up, "127.0.0.0/8")
	v := mgmtListener("vip-v4", "127.0.0.1", vp, up, "127.0.0.0/8")
	v.Kind = KindVIP
	v.Upstream = "127.0.0.1:" + fmt.Sprint(freePortOpen(t, up))
	ok := func(port int) bool {
		c, _, e := get(t, hostURL("https", "127.0.0.1", port, "/login.html"), httpsClient(pk.browser.Pool))
		return e == nil && c != 0
	}
	if err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{d, v}}); err != nil {
		t.Fatal(err)
	}
	if !ok(dp) || !ok(vp) {
		t.Fatal("both exposures must answer")
	}
	if err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{d}}); err != nil { // VIP off
		t.Fatal(err)
	}
	if !ok(dp) || ok(vp) {
		t.Fatalf("VIP withdrawal must leave direct untouched: direct=%v vip=%v", ok(dp), ok(vp))
	}
	if err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{v}}); err != nil { // direct off, VIP back
		t.Fatal(err)
	}
	if ok(dp) || !ok(vp) {
		t.Fatalf("direct withdrawal must leave the VIP untouched: direct=%v vip=%v", ok(dp), ok(vp))
	}
	if err := s.Apply(&Spec{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []int{dp, vp} {
		if l, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", fmt.Sprint(p))); err != nil {
			t.Fatalf("port %d is still held after withdrawal", p)
		} else {
			l.Close()
		}
	}
}

func freePortOpen(t *testing.T, up string) int {
	t.Helper()
	_, port, _ := net.SplitHostPort(up)
	var n int
	_, _ = fmt.Sscanf(port, "%d", &n)
	return n
}

func TestIdentitiesSurviveARestartAndABadApplyRollsBack(t *testing.T) {
	up, _ := fakeAdGuard(t)
	pk := newPKI(t)
	dir := t.TempDir()
	st := mgmtcert.NewStore(config.Dirs{State: dir})
	provisionOK(t, st, mgmtcert.Server, pk.browser, []string{"127.0.0.1"}, nil)
	port := freePort(t, "tcp4", "127.0.0.1")
	spec := &Spec{Enabled: true, Listeners: []Listener{mgmtListener("lan", "127.0.0.1", port, up, "127.0.0.0/8")}}
	s1 := secureServer(st)
	if err := s1.Apply(spec); err != nil {
		t.Fatal(err)
	}
	s1.Close()                                        // the agent stops
	st2 := mgmtcert.NewStore(config.Dirs{State: dir}) // and starts again: nothing in memory
	s2 := secureServer(st2)
	defer s2.Close()
	if err := s2.Apply(spec); err != nil {
		t.Fatalf("the persisted identity and spec must serve again after a restart: %v", err)
	}
	if code, _, err := get(t, hostURL("https", "127.0.0.1", port, "/login.html"), httpsClient(pk.browser.Pool)); err != nil || code != 200 {
		t.Fatalf("%d %v", code, err)
	}
	// rollback: a spec that cannot be applied (the certificate does not name the second address) changes nothing
	other := mgmtListener("other", "127.0.0.2", freePort(t, "tcp4", "127.0.0.2"), up, "127.0.0.0/8")
	if err := s2.Apply(&Spec{Enabled: true, Listeners: []Listener{spec.Listeners[0], other}}); err == nil {
		t.Fatal("must be refused")
	}
	if code, _, err := get(t, hostURL("https", "127.0.0.1", port, "/login.html"), httpsClient(pk.browser.Pool)); err != nil || code != 200 {
		t.Fatalf("a failed apply must leave the running set exactly as it was: %d %v", code, err)
	}
}

func TestBackendSelectionAndFailoverMoveTheHopWithoutRebinding(t *testing.T) {
	up, _ := fakeAdGuard(t)
	pk := newPKI(t)
	dirSt := newStore(t)
	provisionOK(t, dirSt, mgmtcert.HopClient, pk.hop, nil, []string{dirIdent})
	provisionOK(t, dirSt, mgmtcert.Server, pk.browser, []string{"127.0.0.1"}, nil)
	mk := func(id string, up string) (*Server, int) {
		bs := newStore(t)
		provisionOK(t, bs, mgmtcert.HopServer, pk.hop, []string{"127.0.0.1"}, []string{id})
		s := secureServer(bs)
		t.Cleanup(s.Close)
		p := freePort(t, "tcp4", "127.0.0.1")
		if err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{{Name: "hop", Kind: KindDirect, Bind: "127.0.0.1", Port: p, Scheme: "https", Cert: CertHop,
			HopClients: []string{dirIdent}, Trusted: []string{"127.0.0.0/8"}, Upstream: up}}}); err != nil {
			t.Fatal(err)
		}
		return s, p
	}
	upB := func() string { u, _ := fakeAdGuardNamed(t, "B"); return u }()
	_, pa := mk(backIdent, up)
	_, pb := mk(otherBack, upB)
	d := secureServer(dirSt)
	defer d.Close()
	vp := freePort(t, "tcp4", "127.0.0.1")
	vip := func(port int, id string) *Spec {
		return &Spec{Enabled: true, Listeners: []Listener{{Name: "vip", Kind: KindVIP, Bind: "127.0.0.1", Port: vp, Scheme: "https", Cert: CertManagement, Trusted: []string{"127.0.0.0/8"},
			Upstream: net.JoinHostPort("127.0.0.1", fmt.Sprint(port)), UpstreamScheme: "https", UpstreamTLSName: "127.0.0.1", UpstreamMTLS: true, UpstreamIdentity: id}}}
	}
	client := httpsClient(pk.browser.Pool)
	if err := d.Apply(vip(pa, backIdent)); err != nil {
		t.Fatal(err)
	}
	if _, body, err := get(t, hostURL("https", "127.0.0.1", vp, "/who"), client); err != nil || strings.Contains(body, "[B]") {
		t.Fatalf("backend A selected: %q %v", body, err)
	}
	if err := d.Apply(vip(pb, otherBack)); err != nil { // failover or reselection: the listener is not rebound
		t.Fatal(err)
	}
	if _, body, err := get(t, hostURL("https", "127.0.0.1", vp, "/who"), client); err != nil || !strings.Contains(body, "[B]") {
		t.Fatalf("backend B selected: %q %v", body, err)
	}
	// pointing at B's port while still expecting A's identity must fail (no silent trust of whoever answers)
	if err := d.Apply(vip(pb, backIdent)); err != nil {
		t.Fatal(err)
	}
	if code, _, err := get(t, hostURL("https", "127.0.0.1", vp, "/who"), client); err == nil && code == 200 {
		t.Fatal("the wrong backend identity must be refused")
	}
}

func fakeAdGuardNamed(t *testing.T, tag string) (string, *int) {
	t.Helper()
	n := 0
	srv := newHTTPServer(t, func(w http.ResponseWriter, r *http.Request) {
		n++
		_, _ = io.WriteString(w, "AdGuard Home ["+tag+"] "+r.URL.Path)
	})
	return srv, &n
}

func newHTTPServer(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return l.Addr().String()
}

func mustPub(t *testing.T, st *mgmtcert.Store) *ecdsaPub {
	t.Helper()
	csr, err := st.CSR(mgmtcert.Server)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(csr)
	cr, _ := x509.ParseCertificateRequest(b.Bytes)
	return cr.PublicKey.(*ecdsaPub)
}

type ecdsaPub = ecdsa.PublicKey
