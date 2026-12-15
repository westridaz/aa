package adminaccess

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// runtimeConf is what a running listener enforces. It is swapped atomically when only the policy changes, so a
// change of trusted networks or upstream never rebinds the port and never drops the listener.
type runtimeConf struct {
	l       Listener
	trusted []netip.Prefix
	proxy   *httputil.ReverseProxy
	cert    *certCache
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

// Server owns the listeners of one agent.
type Server struct {
	Logger *log.Logger
	// ListenConfig opens a listener; production sets IP_FREEBIND for vip listeners so a director that does not
	// currently own the VIP still holds the listener ready for a VRRP change.
	Listen func(network, addr string, freebind bool) (net.Listener, error)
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

func buildConf(sp *Spec, l Listener) (*runtimeConf, error) {
	rc := &runtimeConf{l: l}
	for _, c := range l.Trusted {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, err
		}
		rc.trusted = append(rc.trusted, p.Masked())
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
	if scheme == "https" {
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
	if l.Scheme == "https" {
		rc.cert = newCertCache(sp.CertFile, sp.KeyFile)
	}
	return rc, nil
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
			cfg := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: rc.cert.get, NextProtos: []string{"http/1.1"}}
			return tls.Server(c, cfg), nil
		}
		return c, nil
	}
}

func (s *Server) open(sp *Spec, l Listener) (*running, error) {
	rc, err := buildConf(sp, l)
	if err != nil {
		return nil, err
	}
	if l.Scheme == "https" {
		if err := rc.cert.check(); err != nil {
			return nil, fmt.Errorf("the managed certificate cannot be loaded: %w", err)
		}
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
			_ = r.srv.Close()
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
			if endpoint(c) == endpoint(l) && c.Kind == l.Kind && c.Scheme == l.Scheme {
				rc, err := buildConf(sp, l)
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
				_ = old.srv.Close()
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
			_ = old.srv.Close()
		}
		s.ls[n] = r
	}
	for n, r := range s.ls {
		if _, keep := want[n]; !keep {
			_ = r.srv.Close()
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
}

// Status lists the running listeners and the ones that failed to start.
func (s *Server) Status(ctx context.Context) []ListenerStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []ListenerStatus
	for _, r := range s.ls {
		c := r.conf.Load().l
		st := ListenerStatus{Name: c.Name, Kind: c.Kind, Endpoint: c.Endpoint(), Scheme: c.Scheme, State: "listening", Trusted: c.Trusted, Upstream: c.Upstream, Accepted: r.accepted.Load(), Denied: r.denied.Load()}
		d := net.Dialer{Timeout: 1500 * time.Millisecond}
		cn, err := d.DialContext(ctx, "tcp", c.Upstream)
		ok := err == nil
		if ok {
			_ = cn.Close()
		}
		st.UpstreamReachable = &ok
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
		_ = r.srv.Close()
		delete(s.ls, n)
	}
}

// Err for tests.
var ErrNotListening = errors.New("not listening")
