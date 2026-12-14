package dohgw

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Status is what the gateway reports. Ready means the whole chain works, not
// that a port is open: the certificate is loaded and valid, a real query round
// trip through AdGuard Home succeeds, and the exposure guard passes.
type Status struct {
	State     string            `json:"state"` // starting, ready, not_ready
	Reasons   []string          `json:"reasons,omitempty"`
	Cert      CertState         `json:"certificate"`
	UpdatedAt time.Time         `json:"updated_at"`
	Listening []string          `json:"listening,omitempty"`
	Counters  map[string]uint64 `json:"counters,omitempty"`
	// ClientIdentity names how the client address reaches AdGuard Home.
	ClientIdentity string `json:"client_identity"`
}

// Options are the replaceable parts of a Server.
type Options struct {
	Certs         CertSource
	Now           func() time.Time
	ReadyInterval time.Duration
	Logger        *log.Logger
	GuardDial     func(ctx context.Context, network, addr string) (net.Conn, error)
	// ControlAllowUID decides which peer uid may use the control socket; nil means root only.
	// Tests set it to the running user; nothing in a configuration file can.
	ControlAllowUID func(uid int) bool
}

// Server is the gateway process.
type Server struct {
	p      *Parsed
	o      Options
	fwd    *forwarder
	h      *Handler
	guard  *Guard
	ready  atomic.Bool
	mu     sync.Mutex
	status Status
	srvs   []*http.Server
	ctl    *http.Server
	addrs  []string
}

// New builds a Server; nothing listens until Run.
func New(p *Parsed, o Options) (*Server, error) {
	if o.Certs == nil {
		return nil, errors.New("a certificate source is required")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.ReadyInterval <= 0 {
		o.ReadyInterval = 5 * time.Second
	}
	if o.Logger == nil {
		o.Logger = log.New(os.Stderr, "doh-gateway: ", log.LstdFlags)
	}
	s := &Server{p: p, o: o}
	s.fwd = newForwarder(p.UpstreamAP, p.Lim.upstream())
	s.h = newHandler(p.TLSName, s.fwd, s.ready.Load, p.Lim.MaxInflight)
	var client []netip.Addr
	for _, ap := range p.ListenAddrs {
		client = append(client, ap.Addr())
	}
	s.guard = &Guard{ClientAddrs: client, Listen: p.ListenAddrs, AdminPorts: p.AdminPorts, TLSName: p.TLSName, Leaf: o.Certs.Leaf, Dial: o.GuardDial}
	s.status = Status{State: "starting", ClientIdentity: "x-forwarded-for from the connection peer; AdGuard Home must list loopback in trusted_proxies"}
	return s, nil
}

// Handler exposes the HTTP handler (tests and the self-check use it).
func (s *Server) Handler() *Handler { return s.h }

// Status returns the latest readiness.
func (s *Server) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.status
	st.Counters = s.counters()
	return st
}

func (s *Server) counters() map[string]uint64 {
	c := s.h.C
	return map[string]uint64{
		"ok": c.OK.Load(), "bad_request": c.BadRequest.Load(), "not_found": c.NotFound.Load(),
		"method_not_allowed": c.MethodNotAllowed.Load(), "unsupported_media": c.UnsupportedMedia.Load(),
		"not_acceptable": c.NotAcceptable.Load(), "too_large": c.TooLarge.Load(), "misdirected": c.Misdirected.Load(),
		"busy": c.Busy.Load(), "not_ready": c.NotReady.Load(), "upstream_failed": c.UpstreamFailed.Load(),
	}
}

// Evaluate runs the readiness chain once and publishes the result.
func (s *Server) Evaluate(ctx context.Context) Status {
	now := s.o.Now()
	var reasons []string
	cs := s.o.Certs.Check(now)
	if !cs.Loaded {
		reasons = append(reasons, "certificate")
	}
	if err := s.selfForward(ctx); err != nil {
		reasons = append(reasons, "forwarding")
	}
	if cs.Loaded { // the self-probe needs the served certificate
		if err := s.guard.Check(ctx); err != nil {
			reasons = append(reasons, "exposure")
		}
	}
	sort.Strings(reasons)
	st := Status{State: "ready", Cert: cs, UpdatedAt: now.UTC(), Listening: s.addrs,
		ClientIdentity: "x-forwarded-for from the connection peer; AdGuard Home must list loopback in trusted_proxies"}
	if len(reasons) > 0 {
		st.State, st.Reasons = "not_ready", reasons
	}
	was := s.ready.Swap(st.State == "ready")
	if was != (st.State == "ready") {
		s.o.Logger.Printf("readiness changed: %s %v", st.State, reasons)
	}
	s.mu.Lock()
	s.status = st
	s.mu.Unlock()
	s.writeStatus()
	return s.Status()
}

// selfForward sends a real query ("." NS) through the forwarding path, exactly
// as a client's request would travel, so readiness proves the local AdGuard
// Home answers DNS over its DoH endpoint, not merely that a port is open.
func (s *Server) selfForward(ctx context.Context) error {
	q, err := BuildQuery(0x5a5a, "", 2)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, s.fwd.timeout)
	defer cancel()
	_, _, err = s.fwd.exchange(cctx, q, 0x5a5a, netip.MustParseAddr("127.0.0.1"))
	return err
}

func (s *Server) writeStatus() {
	if s.p.StatusFile == "" {
		return
	}
	raw, err := json.Marshal(s.Status())
	if err != nil {
		return
	}
	WriteStatusFile(s.p.StatusFile, raw)
}

// WriteStatusFile replaces path atomically (mode 0644: it holds no secrets).
func WriteStatusFile(path string, raw []byte) {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".status-*")
	if err != nil {
		return
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return
	}
	_ = tmp.Chmod(0o644)
	if tmp.Close() != nil {
		return
	}
	_ = os.Rename(name, path)
}

func (s *Server) tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS12,
		GetCertificate:         s.o.Certs.GetCertificate,
		NextProtos:             []string{"h2", "http/1.1"},
		SessionTicketsDisabled: true,
	}
}

// Run listens on every configured address and serves until ctx ends. A listen
// failure on any address is fatal: a gateway that serves only some of its
// addresses would look healthy to the probes of the others.
func (s *Server) Run(ctx context.Context) error {
	lc := listenConfig()
	var lns []net.Listener
	closeAll := func() {
		for _, l := range lns {
			l.Close()
		}
	}
	for _, ap := range s.p.ListenAddrs {
		network := "tcp4"
		if ap.Addr().Is6() {
			network = "tcp6"
		}
		l, err := lc.Listen(ctx, network, ap.String())
		if err != nil {
			closeAll()
			return fmt.Errorf("listen %s: %w", ap, err)
		}
		lns = append(lns, newLimitListener(l, s.p.Lim.MaxConns, s.p.Lim.MaxConnsPerIP))
		s.addrs = append(s.addrs, ap.String())
	}
	if err := s.serveControl(ctx); err != nil {
		closeAll()
		return fmt.Errorf("control socket: %w", err)
	}
	errc := make(chan error, len(lns))
	for _, l := range lns {
		srv := &http.Server{
			Handler:           s.h,
			TLSConfig:         s.tlsConfig(),
			MaxHeaderBytes:    s.p.Lim.MaxHeaderBytes,
			ReadHeaderTimeout: s.p.Lim.header(),
			ReadTimeout:       s.p.Lim.read(),
			WriteTimeout:      s.p.Lim.write(),
			IdleTimeout:       s.p.Lim.idle(),
			ErrorLog:          log.New(discard{}, "", 0), // request-derived text never reaches the log
			HTTP2: &http.HTTP2Config{
				MaxConcurrentStreams:          s.p.Lim.MaxStreams,
				MaxReadFrameSize:              1 << 14,
				MaxReceiveBufferPerConnection: 1 << 18,
				MaxReceiveBufferPerStream:     1 << 16,
			},
		}
		s.srvs = append(s.srvs, srv)
		go func(srv *http.Server, l net.Listener) { errc <- srv.ServeTLS(l, "", "") }(srv, l)
	}
	go func() {
		t := time.NewTicker(s.o.ReadyInterval)
		defer t.Stop()
		s.Evaluate(ctx)
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.Evaluate(ctx)
			}
		}
	}()
	s.o.Logger.Printf("listening on %v", s.addrs)
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			s.shutdown()
			return err
		}
	}
	s.ready.Store(false)
	s.shutdown()
	return nil
}

func (s *Server) shutdown() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for _, srv := range s.srvs {
		wg.Add(1)
		go func(srv *http.Server) {
			defer wg.Done()
			if srv.Shutdown(ctx) != nil {
				srv.Close()
			}
		}(srv)
	}
	wg.Wait()
	s.mu.Lock()
	s.status.State, s.status.Reasons = "not_ready", []string{"stopped"}
	s.mu.Unlock()
	s.writeStatus()
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }
