// Package certificates is the agent role that keeps the backend's service certificate (R5).
//
// It reuses the existing FourNine NPMplus distribution unchanged: the restricted SSH receiver
// (`adguard-cert-deploy`) keeps writing /etc/adguardhome/certs/{fullchain,privkey}.pem. This role
// only READS those files, as root, as untrusted candidates (certstore), keeps the last known good
// generation on disk, publishes it, and reports expiry. It never writes to the receiver's files,
// never touches its SSH authorisation, and never runs on a director (a director has no TLS
// service, and its spec never contains this role).
//
// Publishing: the DoH gateway receives a validated renewal over its authenticated control socket
// (hot reload, no restart); AdGuard Home reads the live generation by path and reloads it itself
// (see the AdGuard policy). Both are configured to use the store, never the receiver's files, so a
// bad renewal can reach neither.
//
// The role is locked: a production build refuses an enabled spec (Available is false). It starts
// no loop and reads no certificate until R5's activation requirements are met and the lock is lifted
// in a later, separately approved change.
package certificates

import (
	"adguard-admin/agent/internal/activation"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"adguard-admin/agent/internal/certstore"
	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/dnsprobe"
	"adguard-admin/agent/internal/dohgw"
	"adguard-admin/agent/internal/roles"
)

const (
	DefaultSourceCert    = "/etc/adguardhome/certs/fullchain.pem" // the receiver's files, read only
	DefaultSourceKey     = "/etc/adguardhome/certs/privkey.pem"
	DefaultGatewaySocket = "/run/adguard-admin-doh-gateway/control.sock"
)

// Available says whether this build may manage certificates. False in every production build.
var Available = false

// Spec is the desired state.
type Spec struct {
	Enabled       bool   `json:"enabled"`
	TLSName       string `json:"tls_name"`
	SourceCert    string `json:"source_cert,omitempty"`
	SourceKey     string `json:"source_key,omitempty"`
	WarnDays      int    `json:"warn_days,omitempty"`     // default 14
	CriticalDays  int    `json:"critical_days,omitempty"` // default 5
	IntervalS     int    `json:"interval_s,omitempty"`    // default 60, 10..3600
	GatewaySocket string `json:"gateway_socket,omitempty"`
	MinRemainingH int    `json:"min_remaining_hours,omitempty"` // a candidate must outlast this; default 1
}

// Role implements roles.Role.
type Role struct {
	Dirs   config.Dirs
	Logger *log.Logger
	// Ctx bounds the background loop; main sets it to the process context.
	Ctx      context.Context
	roots    rootsHolder
	Interval time.Duration // overrides the spec interval (tests)
	// Refuse (R6.4.3) keeps the receiver path from bringing back a certificate the manager withdrew or whose managed delivery failed here.
	Refuse func(leafFP string, liveUsable bool) bool
	// Promoted (R6.4.3) runs after a renewal became live, so AdGuard Home can be told to read its files again: switching the live link
	// gives it no file event.
	Promoted func()

	mu      sync.Mutex
	y       *certstore.Syncer
	cancel  context.CancelFunc
	pub     publishState
	lastLvl string
	spec    *Spec
	wg      sync.WaitGroup
}

type publishState struct {
	At          time.Time `json:"at,omitempty"`
	Result      string    `json:"result,omitempty"` // pushed, current, gateway_unreachable, refused:<reason>
	GatewayFP   string    `json:"gateway_fingerprint,omitempty"`
	GatewayOK   bool      `json:"gateway_current"`
	GatewayInfo string    `json:"gateway,omitempty"`
}

// New builds the role.
func New(d config.Dirs, logger *log.Logger) *Role {
	if logger == nil {
		logger = log.New(os.Stderr, "certificates: ", log.LstdFlags)
	}
	return &Role{Dirs: d, Logger: logger, Ctx: context.Background()}
}

func (r *Role) Name() string { return "certificates" }

// Decode validates a spec without touching the host.
func (r *Role) Decode(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	s := &Spec{Enabled: true}
	if err := dec.Decode(s); err != nil {
		return nil, fmt.Errorf("invalid certificates spec: %w", err)
	}
	if !s.Enabled {
		return &Spec{Enabled: false}, nil
	}
	if !Available && !activation.Any() {
		return nil, errors.New("certificate management is not available in this agent build (encrypted DNS services are locked until the activation requirements are met)")
	}
	if _, err := dnsprobe.ValidTLSName(s.TLSName); err != nil {
		return nil, fmt.Errorf("tls_name: %w", err)
	}
	def := func(v *string, d string) {
		if *v == "" {
			*v = d
		}
	}
	def(&s.SourceCert, DefaultSourceCert)
	def(&s.SourceKey, DefaultSourceKey)
	def(&s.GatewaySocket, DefaultGatewaySocket)
	for _, p := range []string{s.SourceCert, s.SourceKey, s.GatewaySocket} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return nil, fmt.Errorf("path %q must be clean and absolute", p)
		}
	}
	if s.SourceCert == s.SourceKey {
		return nil, errors.New("source_cert and source_key must differ")
	}
	if s.WarnDays == 0 {
		s.WarnDays = 14
	}
	if s.CriticalDays == 0 {
		s.CriticalDays = 5
	}
	if s.CriticalDays < 1 || s.WarnDays <= s.CriticalDays || s.WarnDays > 365 {
		return nil, errors.New("warn_days must be greater than critical_days, and both positive (warn at most 365)")
	}
	if s.IntervalS == 0 {
		s.IntervalS = 60
	}
	if s.IntervalS < 10 || s.IntervalS > 3600 {
		return nil, errors.New("interval_s must be between 10 and 3600")
	}
	if s.MinRemainingH == 0 {
		s.MinRemainingH = 1
	}
	if s.MinRemainingH < 1 || s.MinRemainingH > 24*30 {
		return nil, errors.New("min_remaining_hours out of range")
	}
	return s, nil
}

func specHash(s *Spec) string {
	b, _ := json.Marshal(s)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])[:12]
}

// StoreDir is where generations live.
func (r *Role) StoreDir() string { return r.Dirs.Certs() }

// Converge brings the host to the spec: it syncs once, synchronously, so a host with no valid
// certificate fails here (and the gateway role, which depends on a live generation, never starts),
// then (re)starts the renewal loop.
func (r *Role) Converge(ctx context.Context, spec any, _ string, report roles.Reporter) (roles.Outcome, error) {
	s := spec.(*Spec)
	r.stop()
	if !s.Enabled {
		return roles.Outcome{Enabled: false}, nil // the store is kept: it is the last known good
	}
	report("configuring", "checking the service certificate")
	y := r.newSyncer(s)
	if err := y.Store.Open(); err != nil {
		return roles.Outcome{}, fmt.Errorf("the certificate store cannot be opened: %w", err)
	}
	res := y.Sync()
	r.logResult(res)
	g, _ := y.Live()
	if g == nil {
		return roles.Outcome{}, fmt.Errorf("no valid service certificate: %s", res.Reason)
	}
	r.publish(ctx, s, y)
	r.start(s, y)
	v := specHash(s) + "-" + g.Info.Fingerprint[:8]
	if res.Outcome == certstore.Rejected {
		// A good certificate is serving but the offered renewal was refused: converged, with a warning.
		return roles.Outcome{Enabled: true, Version: v}, nil
	}
	return roles.Outcome{Enabled: true, Version: v}, nil
}

func (r *Role) newSyncer(s *Spec) *certstore.Syncer {
	return &certstore.Syncer{
		Source: certstore.Source{CertPath: s.SourceCert, KeyPath: s.SourceKey},
		Store:  &certstore.Store{Dir: r.StoreDir()}, Name: s.TLSName, Roots: r.roots.pool(),
		MinRemaining: time.Duration(s.MinRemainingH) * time.Hour, WarnDays: s.WarnDays, CritDays: s.CriticalDays, Refuse: r.Refuse,
	}
}

func (r *Role) start(s *Spec, y *certstore.Syncer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ctx, cancel := context.WithCancel(r.Ctx)
	r.cancel, r.y, r.spec = cancel, y, s
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		every := time.Duration(s.IntervalS) * time.Second
		if r.Interval > 0 {
			every = r.Interval
		}
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				r.Tick(ctx)
			}
		}
	}()
}

func (r *Role) stop() {
	r.mu.Lock()
	cancel := r.cancel
	r.cancel = nil
	r.mu.Unlock()
	if cancel != nil {
		cancel()
		r.wg.Wait()
	}
}

// Tick is one renewal cycle: sync the candidate, then make the gateway current.
func (r *Role) Tick(ctx context.Context) {
	r.mu.Lock()
	y, s := r.y, r.spec
	r.mu.Unlock()
	if y == nil || s == nil {
		return
	}
	res := y.Sync()
	r.logResult(res)
	r.publish(ctx, s, y)
	r.watchExpiry(y)
}

func (r *Role) logResult(res certstore.Result) {
	switch {
	case res.Outcome == certstore.Promoted:
		r.Logger.Printf("a renewed certificate was validated and is now the last known good")
		if r.Promoted != nil {
			r.Promoted()
		}
	case res.Outcome == certstore.Rejected && res.Fresh:
		r.Logger.Printf("a certificate candidate was refused (%s); the last known good keeps serving", res.Reason)
	}
}

// watchExpiry logs when the expiry level changes, once per change, so an alert exists before the
// certificate lapses without a line per cycle.
func (r *Role) watchExpiry(y *certstore.Syncer) {
	rep := y.Report()
	r.mu.Lock()
	changed := rep.State != r.lastLvl
	r.lastLvl = rep.State
	r.mu.Unlock()
	if changed && rep.State != certstore.StateOK && rep.State != certstore.StateNone {
		r.Logger.Printf("service certificate expiry: %s (%d days left)", rep.State, rep.DaysLeft)
	}
}

// publish makes the running gateway serve the live generation. A gateway that is not running is
// fine: its unit loads the live generation when it starts.
func (r *Role) publish(ctx context.Context, s *Spec, y *certstore.Syncer) {
	st := publishState{At: time.Now().UTC()}
	g, err := y.Live()
	if err != nil {
		st.Result = "no_live_certificate"
		r.setPub(st)
		return
	}
	cs, err := dohgw.QueryCert(ctx, s.GatewaySocket)
	if err != nil {
		st.Result = "gateway_unreachable"
		r.setPub(st)
		return
	}
	st.GatewayFP = cs.Fingerprint
	if cs.Fingerprint == g.Info.Fingerprint && cs.Loaded {
		st.Result, st.GatewayOK = "current", true
		r.setPub(st)
		return
	}
	c, e1 := os.ReadFile(g.CertPath())
	k, e2 := os.ReadFile(g.KeyPath())
	if e1 != nil || e2 != nil {
		st.Result = "store_unreadable"
		r.setPub(st)
		return
	}
	res, err := dohgw.Push(ctx, s.GatewaySocket, c, k)
	if err != nil {
		st.Result = "refused:" + res.Reason
		if res.Reason == "" {
			st.Result = "gateway_unreachable"
		}
		r.Logger.Printf("the gateway did not take the live certificate (%s)", st.Result)
		r.setPub(st)
		return
	}
	st.Result, st.GatewayFP, st.GatewayOK = "pushed", res.Fingerprint, true
	r.Logger.Printf("the gateway is serving the renewed certificate")
	r.setPub(st)
}

func (r *Role) setPub(p publishState) { r.mu.Lock(); r.pub = p; r.mu.Unlock() }

// Status renders the role's status body: expiry, failures and publication. It holds no path
// of a key and no key material.
func (r *Role) Status(_ context.Context, _ any, _ roles.Common) (any, error) {
	r.mu.Lock()
	y, pub := r.y, r.pub
	r.mu.Unlock()
	// Three different facts, never conflated (R6.2.6): "available" is what this BUILD contains (a compile-time flag, false in
	// every production build); "authorized" is what the operator has activated at run time (the activation store); "ready" is
	// whether the role is actually holding a usable certificate right now. A production build whose role runs through
	// activation reports available=false, authorized=true, ready=true.
	authorized := activation.Any()
	body := map[string]any{"available": Available, "authorized": authorized, "ready": false}
	if y != nil {
		rep := y.Report()
		body["certificate"] = rep
		body["publication"] = pub
		body["ready"] = (Available || authorized) &&
			(rep.State == certstore.StateOK || rep.State == certstore.StateWarning || rep.State == certstore.StateCritical)
	}
	return body, nil
}

// Stop ends the loop (shutdown).
func (r *Role) Stop() { r.stop() }
