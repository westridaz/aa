package adminaccess

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"adguard-admin/agent/internal/mgmtcert"
)

// runtimeConf is what a running listener enforces. It is swapped atomically when only the policy changes, so a
// change of trusted networks or upstream never rebinds the port and never drops the listener.
type runtimeConf struct {
	l       Listener
	trusted []netip.Prefix
	proxy   *httputil.ReverseProxy
	cert    *certCache
	certs   *mgmtcert.Store
	// hopAllowed are the client identities a hop listener accepts (R6.2.6); redirectTo is the fixed https base a
	// redirect listener sends requests to, built from the target listener's own address and port.
	hopAllowed map[string]bool
	redirectTo string
}

type running struct {
	name  string
	ln    net.Listener
	srv   *http.Server
	conf  atomic.Pointer[runtimeConf]
	since time.Time
	// counters, for status and tests
	denied   atomic.Int64
	accepted atomic.Int64
}

// stop ends the server and the socket even if Serve has not started yet (a close that races the start would otherwise
// leave the port bound).
func (r *running) stop() {
	_ = r.srv.Close()
	_ = r.ln.Close()
}

// Server owns the listeners of one agent.
type Server struct {
	Logger *log.Logger
	// ListenConfig opens a listener; production sets IP_FREEBIND for vip listeners so a director that does not
	// currently own the VIP still holds the listener ready for a VRRP change.
	Listen func(network, addr string, freebind bool) (net.Listener, error)
	// Certs holds the management identities (server, hop-server, hop-client). Nil on a build without them.
	Certs *mgmtcert.Store
	// CheckAddr refuses an address that must not carry administration (a VIP on a backend's loopback).
	CheckAddr func(l Listener) error

	mu     sync.Mutex
	ls     map[string]*running
	failed map[string]string
}

// New returns a Server with the production listen function.
func New(logger *log.Logger) *Server {
	return &Server{Logger: logger, Listen: listenReal, CheckAddr: checkAddrReal, ls: map[string]*running{}, failed: map[string]string{}}
}

func (s *Server) logf(f string, a ...any) {
	if s.Logger != nil {
		s.Logger.Printf(f, a...)
	}
}

func endpoint(l Listener) string { return net.JoinHostPort(l.Bind, fmt.Sprint(l.Port)) }

func (s *Server) buildConf(sp *Spec, l Listener) (*runtimeConf, error) {
	rc := &runtimeConf{l: l, certs: s.Certs}
	for _, c := range l.Trusted {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, err
		}
		rc.trusted = append(rc.trusted, p.Masked())
	}
	if l.Kind == KindRedirect {
		for _, t := range sp.Listeners {
			if t.Name == l.RedirectTo {
				rc.redirectTo = "https://" + endpoint(t)
			}
		}
		if rc.redirectTo == "" {
			return nil, fmt.Errorf("redirect target %q is not in the specification", l.RedirectTo)
		}
		return rc, nil
	}
	if l.Cert == CertHop {
		rc.hopAllowed = map[string]bool{}
		for _, id := range l.HopClients {
			rc.hopAllowed[id] = true
		}
	}
	scheme := l.UpstreamScheme
	if scheme == "" {
		scheme = "http"
	}
	target := &url.URL{Scheme: scheme, Host: l.Upstream}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if l.UpstreamSource != "" {
		if a, err := netip.ParseAddr(l.UpstreamSource); err == nil {
			dialer.LocalAddr = &net.TCPAddr{IP: a.AsSlice()}
		}
	}
	tr := &http.Transport{
		DialContext:           dialer.DialContext,
		ResponseHeaderTimeout: 60 * time.Second,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConnsPerHost:   4,
	}
	if l.UpstreamMTLS {
		// Mutual TLS or nothing: the backend must present its hop identity under the hop CA, this host presents its own, and
		// a failure ends the request. Nothing here can fall back to a plain connection.
		certs := s.Certs
		tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if certs == nil {
				return nil, errors.New("no management identities on this agent")
			}
			m, err := certs.Load(mgmtcert.HopClient)
			if err != nil {
				return nil, err
			}
			raw, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			cfg := &tls.Config{ServerName: l.UpstreamTLSName, RootCAs: m.Roots, Certificates: []tls.Certificate{*m.Pair}, MinVersion: tls.VersionTLS13,
				VerifyConnection: func(cs tls.ConnectionState) error {
					if len(cs.PeerCertificates) == 0 || !hasURI(cs.PeerCertificates[0], l.UpstreamIdentity) {
						return errors.New("the backend presented a certificate that is not the selected backend's identity")
					}
					return nil
				}}
			c := tls.Client(raw, cfg)
			if err := c.HandshakeContext(ctx); err != nil {
				_ = raw.Close()
				return nil, err
			}
			return c, nil
		}
	} else if scheme == "https" {
		// The certificate is always verified, against the name the operator configured; the connection goes to the IP.
		tr.TLSClientConfig = &tls.Config{ServerName: l.UpstreamTLSName, MinVersion: tls.VersionTLS12}
	}
	rc.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = target.Host
		},
		Transport:     tr,
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			http.Error(w, "AdGuard Home did not answer through the management forwarder", http.StatusBadGateway)
		},
	}
	if l.Scheme == "https" && l.Cert == CertLegacy {
		rc.cert = newCertCache(sp.CertFile, sp.KeyFile)
	}
	return rc, nil
}

func hasURI(c *x509.Certificate, want string) bool {
	for _, u := range c.URIs {
		if u.String() == want {
			return true
		}
	}
	return false
}

// tlsConfig is what a client of this https listener negotiates with.
func (rc *runtimeConf) tlsConfig() *tls.Config {
	switch rc.l.Cert {
	case CertManagement:
		return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: rc.certs.GetCertificate(mgmtcert.Server), NextProtos: []string{"http/1.1"}}
	case CertHop:
		certs := rc.certs
		return &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"},
			GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				m, err := certs.Load(mgmtcert.HopServer)
				if err != nil {
					return nil, err
				}
				return &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}, Certificates: []tls.Certificate{*m.Pair},
					ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: m.Roots,
					// Authorization at the handshake as well as on every request: an identity that is valid but not allowed
					// never gets a connection, and the director's probe reports exactly that.
					VerifyConnection: func(cs tls.ConnectionState) error {
						if !rc.identityAllowed(&cs) {
							return errors.New("this identity is not an authorized director of this zone")
						}
						return nil
					}}, nil
			}}
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: rc.cert.get, NextProtos: []string{"http/1.1"}}
}

// identityAllowed says whether the verified client certificate of a hop connection names an allowed director.
func (rc *runtimeConf) identityAllowed(cs *tls.ConnectionState) bool {
	if cs == nil || len(cs.PeerCertificates) == 0 {
		return false
	}
	for _, u := range cs.PeerCertificates[0].URIs {
		if rc.hopAllowed[u.String()] {
			return true
		}
	}
	return false
}

// redirectHandler answers every request with a redirect to the one fixed https address, and forwards nothing. The Host
// header is never read; the path and query are taken from the request line only, and a path that could be read as another
// authority is refused.
func redirectHandler(base string) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Use "+base+" directly: this address only redirects.", http.StatusMethodNotAllowed)
			return
		}
		path := req.URL.EscapedPath()
		if path == "" {
			path = "/"
		}
		if path[0] != '/' || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "\\\r\n") || strings.ContainsAny(req.URL.RawQuery, "\r\n") {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		loc := base + path
		if req.URL.RawQuery != "" {
			loc += "?" + req.URL.RawQuery
		}
		w.Header().Set("Location", loc)
		w.Header().Set("Connection", "close")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusPermanentRedirect)
	}
}

func (rc *runtimeConf) allows(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range rc.trusted {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

type aclListener struct {
	net.Listener
	r *running
}

func (a *aclListener) Accept() (net.Conn, error) {
	for {
		c, err := a.Listener.Accept()
		if err != nil {
			return nil, err
		}
		rc := a.r.conf.Load()
		ap, perr := netip.ParseAddrPort(c.RemoteAddr().String())
		if perr != nil || !rc.allows(ap.Addr()) {
			a.r.denied.Add(1)
			_ = c.Close() // not a trusted network: no response, nothing about what is behind
			continue
		}
		a.r.accepted.Add(1)
		if rc.l.Scheme == "https" {
			return tls.Server(c, rc.tlsConfig()), nil
		}
		return c, nil
	}
}

func (s *Server) open(sp *Spec, l Listener) (*running, error) {
	rc, err := s.buildConf(sp, l)
	if err != nil {
		return nil, err
	}
	if err := s.checkIdentity(rc); err != nil {
		return nil, err
	}
	if s.CheckAddr != nil {
		if err := s.CheckAddr(l); err != nil {
			return nil, err
		}
	}
	network := "tcp4"
	if a, _ := netip.ParseAddr(l.Bind); a.Is6() {
		network = "tcp6"
	}
	ln, err := s.Listen(network, endpoint(l), l.Kind == KindVIP)
	if err != nil {
		return nil, fmt.Errorf("cannot listen on %s: %w", endpoint(l), err)
	}
	r := &running{name: l.Name, ln: ln, since: time.Now()}
	r.conf.Store(rc)
	r.srv = &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			// The accept-time check alone would leave a client that connected while its network was trusted
			// served on its keep-alive connection after the operator withdrew that network. The current policy
			// is therefore checked on every request, and a client that no longer qualifies gets no response.
			rc := r.conf.Load()
			ap, perr := netip.ParseAddrPort(req.RemoteAddr)
			if perr != nil || !rc.allows(ap.Addr()) {
				r.denied.Add(1)
				panic(http.ErrAbortHandler) // closes the connection without writing anything, and is not logged
			}
			if rc.l.Cert == CertHop && !rc.identityAllowed(req.TLS) {
				// A valid hop certificate that is not an allowed director of this zone gets nothing, on every request.
				r.denied.Add(1)
				panic(http.ErrAbortHandler)
			}
			if rc.l.Kind == KindRedirect {
				redirectHandler(rc.redirectTo)(w, req)
				return
			}
			rc.proxy.ServeHTTP(w, req)
		}),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          s.Logger,
	}
	go func() { _ = r.srv.Serve(&aclListener{Listener: ln, r: r}) }()
	return r, nil
}

// Apply makes the listener set equal the spec, transactionally: every listener that needs a new socket is
// opened first, and if any cannot be, the new sockets are closed and the running set is left exactly as it
// was. A listener that keeps its address and port only has its policy swapped: the port is never rebound, a
// widened policy takes effect at once, and a narrowed one cuts off clients that no longer qualify on their next
// request (including on connections they had already opened).
func (s *Server) Apply(sp *Spec) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	want := map[string]Listener{}
	if sp != nil && sp.Enabled {
		for _, l := range sp.Listeners {
			want[l.Name] = l
		}
	}
	type swap struct {
		r  *running
		rc *runtimeConf
	}
	var swaps []swap
	opened := map[string]*running{}
	closeOpened := func() {
		for _, r := range opened {
			r.stop()
		}
	}
	s.failed = map[string]string{}
	var firstErr error
	names := make([]string, 0, len(want))
	for n := range want {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		l := want[n]
		if cur, ok := s.ls[n]; ok {
			c := cur.conf.Load().l
			if endpoint(c) == endpoint(l) && c.Kind == l.Kind && c.Scheme == l.Scheme && c.Cert == l.Cert {
				if err := s.checkIdentityFor(sp, l); err != nil {
					firstErr = fmt.Errorf("%s: %w", n, err)
					s.failed[n] = err.Error()
					break
				}
				rc, err := s.buildConf(sp, l)
				if err != nil {
					firstErr = err
					s.failed[n] = err.Error()
					break
				}
				swaps = append(swaps, swap{cur, rc})
				continue
			}
		}
		// A changed endpoint needs a new socket; it is opened while the old one still runs.
		if s.holds(want, n, l) {
			// the endpoint is held by a different listener of the old set that will be closed: close first
			if old, ok := s.ls[n]; ok && endpoint(old.conf.Load().l) == endpoint(l) {
				old.stop()
				delete(s.ls, n)
			}
		}
		r, err := s.open(sp, l)
		if err != nil {
			firstErr = fmt.Errorf("%s: %w", n, err)
			s.failed[n] = err.Error()
			break
		}
		opened[n] = r
	}
	if firstErr != nil {
		closeOpened()
		return firstErr
	}
	for _, sw := range swaps {
		sw.r.conf.Store(sw.rc)
	}
	for n, r := range opened {
		if old, ok := s.ls[n]; ok {
			old.stop()
		}
		s.ls[n] = r
	}
	for n, r := range s.ls {
		if _, keep := want[n]; !keep {
			r.stop()
			delete(s.ls, n)
		}
	}
	return nil
}

// holds is false in this design: the same endpoint under a changed kind or scheme is the only case, handled by
// closing the old listener of that name just before opening its replacement.
func (s *Server) holds(_ map[string]Listener, n string, l Listener) bool {
	old, ok := s.ls[n]
	return ok && endpoint(old.conf.Load().l) == endpoint(l)
}

// ListenerStatus is what the role reports for one listener.
type ListenerStatus struct {
	Name     string   `json:"name"`
	Kind     string   `json:"kind"`
	Endpoint string   `json:"endpoint"`
	Scheme   string   `json:"scheme"`
	State    string   `json:"state"` // listening or failed
	Error    string   `json:"error,omitempty"`
	Trusted  []string `json:"trusted"`
	Upstream string   `json:"upstream"`
	Accepted int64    `json:"accepted"`
	Denied   int64    `json:"denied"`
	// UpstreamReachable is a plain TCP dial of the upstream, evidence only that something answers there.
	UpstreamReachable *bool `json:"upstream_reachable,omitempty"`

	// R6.2.6. TLS describes the identity an https listener presents right now (from the files it serves, with no key
	// material): its names, expiry and whether it names the listener's own address. MTLS says a hop listener demands a
	// client certificate and how many identities are allowed. UpstreamTLS is an actual mutual-TLS handshake of this host
	// with the selected backend's hop (verified or failed, with the reason), never an assumption.
	TLS         *TLSStatus         `json:"tls,omitempty"`
	MTLS        *MTLSStatus        `json:"mtls,omitempty"`
	UpstreamTLS *UpstreamTLSStatus `json:"upstream_tls,omitempty"`
	RedirectTo  string             `json:"redirect_to,omitempty"`
}

// TLSStatus is the served identity of one https listener.
type TLSStatus struct {
	Source        string   `json:"source"` // management, hop or legacy
	State         string   `json:"state"`  // ok, expiring, expired or none
	Names         []string `json:"names,omitempty"`
	NotAfter      string   `json:"not_after,omitempty"`
	DaysLeft      int      `json:"days_left"`
	Fingerprint   string   `json:"fingerprint,omitempty"`
	CAFingerprint string   `json:"ca_fingerprint,omitempty"`
	CoversBind    bool     `json:"covers_bind"`
	Error         string   `json:"error,omitempty"`
}

// MTLSStatus is the client-certificate requirement of a hop listener.
type MTLSStatus struct {
	ClientRequired bool `json:"client_required"`
	Allowed        int  `json:"allowed_identities"`
}

// UpstreamTLSStatus is the result of a real handshake with the upstream.
type UpstreamTLSStatus struct {
	State    string `json:"state"` // verified or failed
	Identity string `json:"identity,omitempty"`
	Error    string `json:"error,omitempty"`
}

// Status lists the running listeners and the ones that failed to start.
func (s *Server) Status(ctx context.Context) []ListenerStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []ListenerStatus
	for _, r := range s.ls {
		c := r.conf.Load().l
		rc := r.conf.Load()
		st := ListenerStatus{Name: c.Name, Kind: c.Kind, Endpoint: c.Endpoint(), Scheme: c.Scheme, State: "listening", Trusted: c.Trusted, Upstream: c.Upstream, Accepted: r.accepted.Load(), Denied: r.denied.Load()}
		if c.Kind == KindRedirect {
			st.RedirectTo = rc.redirectTo
			st.Upstream = ""
			out = append(out, st)
			continue
		}
		if c.Scheme == "https" {
			st.TLS = s.tlsStatus(c)
		}
		if c.Cert == CertHop {
			st.MTLS = &MTLSStatus{ClientRequired: true, Allowed: len(c.HopClients)}
		}
		d := net.Dialer{Timeout: 1500 * time.Millisecond}
		cn, err := d.DialContext(ctx, "tcp", c.Upstream)
		ok := err == nil
		if ok {
			_ = cn.Close()
		}
		st.UpstreamReachable = &ok
		if c.UpstreamMTLS {
			st.UpstreamTLS = s.probeUpstream(ctx, c)
		}
		out = append(out, st)
	}
	for n, e := range s.failed {
		if _, running := s.ls[n]; !running {
			out = append(out, ListenerStatus{Name: n, State: "failed", Error: e})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Close stops every listener.
func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for n, r := range s.ls {
		r.stop()
		delete(s.ls, n)
	}
}

// Err for tests.
var ErrNotListening = errors.New("not listening")

// checkIdentityFor builds nothing: it makes the same checks a listener start makes, for a listener that only gets a new policy.
func (s *Server) checkIdentityFor(sp *Spec, l Listener) error {
	rc, err := s.buildConf(sp, l)
	if err != nil {
		return err
	}
	return s.checkIdentity(rc)
}

// checkIdentity refuses to run an https listener whose identity is missing, expired, or does not name the address it
// listens on: fail closed, never a different certificate.
func (s *Server) checkIdentity(rc *runtimeConf) error {
	l := rc.l
	if l.Scheme != "https" {
		return nil
	}
	if l.Cert == CertLegacy {
		if err := rc.cert.check(); err != nil {
			return fmt.Errorf("the managed certificate cannot be loaded: %w", err)
		}
		return nil
	}
	if s.Certs == nil {
		return errors.New("this agent build has no management identities")
	}
	switch l.Cert {
	case CertManagement:
		m, err := s.Certs.Load(mgmtcert.Server)
		if err != nil {
			return fmt.Errorf("the management certificate cannot be used: %w", err)
		}
		if err := m.Leaf.VerifyHostname(l.Bind); err != nil {
			return fmt.Errorf("the management certificate does not name %s, so a browser would refuse it", l.Bind)
		}
	case CertHop:
		if _, err := s.Certs.Load(mgmtcert.HopServer); err != nil {
			return fmt.Errorf("the hop certificate cannot be used: %w", err)
		}
	}
	return nil
}

func (s *Server) tlsStatus(c Listener) *TLSStatus {
	t := &TLSStatus{Source: "legacy", State: "none"}
	var p mgmtcert.Purpose
	switch c.Cert {
	case CertManagement:
		t.Source, p = "management", mgmtcert.Server
	case CertHop:
		t.Source, p = "hop", mgmtcert.HopServer
	default:
		return t // the encrypted-DNS certificate generation: reported by the certificates role
	}
	if s.Certs == nil {
		t.Error = "no management identities on this agent"
		return t
	}
	in := s.Certs.Info(p)
	t.State, t.Names, t.DaysLeft, t.Fingerprint, t.CAFingerprint = in.State, in.Names, in.DaysLeft, in.Fingerprint, in.CAFingerprint
	if !in.NotAfter.IsZero() {
		t.NotAfter = in.NotAfter.UTC().Format(time.RFC3339)
	}
	t.CoversBind = in.Covers(c.Bind)
	if _, err := s.Certs.Load(p); err != nil {
		t.Error = err.Error()
	}
	return t
}

// probeUpstream performs the same mutual-TLS handshake a proxied request would, and nothing else: no request is sent.
func (s *Server) probeUpstream(ctx context.Context, c Listener) *UpstreamTLSStatus {
	out := &UpstreamTLSStatus{State: "failed", Identity: c.UpstreamIdentity}
	if s.Certs == nil {
		out.Error = "no management identities on this agent"
		return out
	}
	m, err := s.Certs.Load(mgmtcert.HopClient)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	if c.UpstreamSource != "" {
		if a, err := netip.ParseAddr(c.UpstreamSource); err == nil {
			d.LocalAddr = &net.TCPAddr{IP: a.AsSlice()}
		}
	}
	raw, err := d.DialContext(ctx, "tcp", c.Upstream)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(4 * time.Second))
	tc := tls.Client(raw, &tls.Config{ServerName: c.UpstreamTLSName, RootCAs: m.Roots, Certificates: []tls.Certificate{*m.Pair}, MinVersion: tls.VersionTLS13,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || !hasURI(cs.PeerCertificates[0], c.UpstreamIdentity) {
				return errors.New("the backend presented a certificate that is not the selected backend's identity")
			}
			return nil
		}})
	if err := tc.HandshakeContext(ctx); err != nil {
		out.Error = err.Error()
		return out
	}
	// TLS 1.3 reports a rejected client certificate only on the first read: wait briefly for an alert.
	_ = raw.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	buf := make([]byte, 1)
	if _, err := tc.Read(buf); err != nil {
		var ne net.Error
		if !(errors.As(err, &ne) && ne.Timeout()) {
			out.Error = "the backend closed the connection after the handshake: " + err.Error()
			return out
		}
	}
	out.State, out.Error = "verified", ""
	return out
}
