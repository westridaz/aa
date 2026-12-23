// Package unbounddot is the local DNS-over-TLS listener of the managed Unbound (R6.3 C6).
//
// What it is: a separate drop-in file (91-adguard-admin-dot.conf) that makes the managed Unbound also answer DNS-over-TLS on
// 127.0.0.1 and ::1, port 8535 only, with this host's own private certificate. Plain DNS on 5335 is not touched and is
// verified again after every change.
//
// What gates it, three independent things (the R6.3 rule, never conflated):
//   - the build: the certificates role stays locked (certificates.Available is false); this package never changes it;
//   - the operator: a "dot" grant in the activation store (scope, expiry). Without one the role refuses to enable; when it expires
//     the listener is withdrawn. A "dot" grant says nothing about "doh" or "doq";
//   - the host: a valid certificate generation for the DoT name in the store, Unbound installed by this agent, a working restart.
//
// Certificates (R6.4.4). The role uses this host's own DoT identity (package dotident): a key made here, signed by the manager's private DoT CA,
// which can vouch for one local namespace only. It never reads the store of the public (wildcard) certificate, so that key cannot reach
// Unbound by any route. The identity is validated again (chain to that CA, host name, key match, expiry margin) and only then copied into
// /etc/unbound/adguard-admin-dot/gen-<fingerprint>/ for the Unbound daemon, which drops privileges and cannot read the store. The copy is
// root:unbound 0750 / 0640. An installed copy that is not from such a CA (a C6 copy of the wildcard) is withdrawn and deleted. No TLS
// verification is ever skipped, here or by the probe that follows.
//
// Safe change: stage, check the file with unbound-checkconf, write the drop-in atomically, restart (C0: a reload is not reliable for
// listeners and certificates), then verify the plain port, the DoT port and a full DoT handshake with name verification. Any failure
// puts the previous drop-in and certificate back, restarts again and verifies plain DNS again. Expiry: warning and critical days are
// reported; an expired certificate or an expired grant withdraws the listener (plain DNS stays).
package unbounddot

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"adguard-admin/agent/internal/activation"
	"adguard-admin/agent/internal/certstore"
	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/dnsprobe"
	"adguard-admin/agent/internal/dotident"
	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/roles"
)

// Fixed by design: the DoT listener is loopback-only on this port. Plain DNS keeps whatever port the effective configuration says.
const (
	RoleName         = "unbound_dot"
	Port             = 8535
	DefaultPlainPort = 5335 // what the managed fragment uses; the real value is read from the effective configuration

	ConfDir    = "/etc/unbound/unbound.conf.d"
	DropIn     = ConfDir + "/91-adguard-admin-dot.conf"
	MainConf   = "/etc/unbound/unbound.conf"
	MainFrag   = ConfDir + "/90-adguard-admin.conf"
	DropInName = "91-adguard-admin-dot.conf"
	CertDir    = "/etc/unbound/adguard-admin-dot"

	// Marker is the first line of the drop-in: the agent recognizes its own file by it and never overwrites any other.
	Marker = "# Managed by adguard-admin-agent (R6.3 C6). Remove the unbound_dot role to remove this file."

	recordFile = "dot.json"
)

// Spec is the desired state. DoT is off by default.
type Spec struct {
	Enabled       bool   `json:"enabled"`
	TLSName       string `json:"tls_name,omitempty"` // the name AdGuard Home dials; the certificate must cover it
	MinRemainingH int    `json:"min_remaining_hours,omitempty"`
	WarnDays      int    `json:"warn_days,omitempty"`
	CriticalDays  int    `json:"critical_days,omitempty"`
}

// Env is everything the role does to the host. Tests replace the hooks; production leaves them nil.
type Env struct {
	Root string
	Run  execx.Runner
	Now  func() time.Time
	// Roots are the trust anchors of the strict verification. nil, which is what production always uses, is the private DoT CA of this
	// host's identity and nothing else (never the system trust store).
	Roots *x509.CertPool
	// GID looks up the Unbound service group.
	GID   func() (int, error)
	Chown func(path string, uid, gid int) error
	// Dial checks that a TCP port accepts connections.
	Dial func(ctx context.Context, addr string) error
	// Handshake does a DoT exchange with full chain and name verification.
	Handshake func(addr, name string, roots *x509.CertPool) error
	Sleep     func(time.Duration)
	// Query asks one DNS server (host:port) a question over UDP and returns the response code and the addresses of the answer.
	Query func(ctx context.Context, server, name string, qtype uint16) (int, []net.IP, error)
	// SystemLookup resolves a name the way the host's resolver does (hosts file first).
	SystemLookup func(ctx context.Context, name string) ([]net.IP, error)
	// AdGuard describes how the running AdGuard Home looks names up; nil (tests) means it is not known.
	AdGuard func(ctx context.Context) (AdGuardView, error)
	// Trust measures AdGuard Home's trust in the private CA (package aghtrust); nil leaves it out of the reports.
	Trust func(ctx context.Context) any
}

// AdGuardView is AdGuard Home's own environment for finding the address of an upstream name.
type AdGuardView struct {
	Root       string // where its process sees "/" (its mount namespace)
	HostsFirst bool   // it asks its hosts file before any bootstrap server
}

func (e Env) query(ctx context.Context, server, name string, qtype uint16) (int, []net.IP, error) {
	if e.Query != nil {
		return e.Query(ctx, server, name, qtype)
	}
	return queryUDP(ctx, server, name, qtype)
}

func (e Env) path(p string) string { return filepath.Join(e.Root, p) }
func (e Env) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}
func (e Env) sleep(d time.Duration) {
	if e.Sleep != nil {
		e.Sleep(d)
		return
	}
	time.Sleep(d)
}
func (e Env) gid() (int, error) {
	if e.GID != nil {
		return e.GID()
	}
	g, err := user.LookupGroup("unbound")
	if err != nil {
		return 0, fmt.Errorf("the unbound service group was not found: %w", err)
	}
	return strconv.Atoi(g.Gid)
}
func (e Env) chown(p string, gid int) error {
	if e.Chown != nil {
		return e.Chown(p, 0, gid)
	}
	return os.Chown(p, 0, gid)
}
func (e Env) dial(ctx context.Context, addr string) error {
	if e.Dial != nil {
		return e.Dial(ctx, addr)
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return c.Close()
}
func (e Env) handshake(addr, name string, roots *x509.CertPool) error {
	if e.Handshake != nil {
		return e.Handshake(addr, name, roots)
	}
	return dnsprobe.ProbeDoTVerified(addr, name, "", 8*time.Second, roots)
}

// Record is what the agent remembers about its own installation. It holds no secret.
type Record struct {
	Fingerprint string    `json:"fingerprint"`
	GenDir      string    `json:"gen_dir"`
	TLSName     string    `json:"tls_name"`
	NotAfter    time.Time `json:"not_after"`
	InstalledAt time.Time `json:"installed_at"`
	Previous    string    `json:"previous_gen_dir,omitempty"` // kept as the last known good
	DropInSHA   string    `json:"drop_in_sha256"`
}

// Role implements roles.Role.
type Role struct {
	Env      Env
	Dirs     config.Dirs
	StateDir string
	// Ident is this host's own DoT certificate and key.
	Ident *dotident.Store
	// Guard keeps this role away from an Unbound configuration change that is in flight (same contract as the unbound role).
	Guard func() (func(), bool)
	// Restoring is true only while the agent reloads its stored specs at start: the grant may not be loaded yet, so Decode must not
	// throw the stored spec away. Converge still enforces the grant on every pass, so nothing runs on a stale spec.
	Restoring bool

	mu   sync.Mutex
	last statusBody
}

type statusBody struct {
	Authorized  bool       `json:"authorized"` // the "dot" grant only; doh and doq are reported separately and never follow it
	DoHGrant    bool       `json:"doh_authorized"`
	DoQGrant    bool       `json:"doq_authorized"`
	Enabled     bool       `json:"enabled"`
	State       string     `json:"state"` // off, ready, warning, critical, withdrawn, error
	Port        int        `json:"port"`
	TLSName     string     `json:"tls_name,omitempty"`
	Cert        *certBody  `json:"certificate,omitempty"`
	Listening   bool       `json:"listening"`
	PlainOK     bool       `json:"plain_dns_ok"`
	PlainPort   int        `json:"plain_port,omitempty"`
	EffectiveOK bool       `json:"effective_config_ok"`       // the whole effective Unbound configuration (not only our file) was validated
	Closed      bool       `json:"listener_closed,omitempty"` // after a withdrawal: the DoT port was seen closed
	Message     string     `json:"message,omitempty"`
	RolledBack  bool       `json:"rolled_back,omitempty"`
	CheckedAt   time.Time  `json:"checked_at,omitempty"`
	Live        bool       `json:"live,omitempty"` // set only by Check: every field below was measured just now, not remembered
	Problems    []string   `json:"problems,omitempty"`
	Grant       *grantBody `json:"grant,omitempty"`
	// Identity is this host's own certificate (R6.4.4), whether or not it is installed for Unbound yet.
	Identity dotident.Status `json:"identity"`
	// Trust is whether AdGuard Home on this host trusts the private CA, measured now.
	Trust any `json:"trust,omitempty"`
}

type certBody struct {
	Fingerprint string    `json:"fingerprint"`
	NotAfter    time.Time `json:"not_after"`
	DaysLeft    int       `json:"days_left"`
}

type grantBody struct {
	Scope   string    `json:"scope"`
	ID      string    `json:"id"`
	Expires time.Time `json:"expires"`
}

// New builds the role.
func New(env Env, d config.Dirs, stateDir string) *Role {
	return &Role{Env: env, Dirs: d, StateDir: stateDir, Ident: &dotident.Store{Dir: filepath.Join(stateDir, "identity"), Now: env.Now}}
}

// roots are the trust anchors of every verification in this role: the private DoT CA of this host's identity or, when the store is gone, of
// the installed copy. A CA that is not limited to one namespace is never one. Never nil, which would mean the system's roots.
func (r *Role) roots() *x509.CertPool {
	if r.Env.Roots != nil {
		return r.Env.Roots
	}
	ca := r.Ident.CA()
	if ca == nil {
		if inst := r.installed(); inst != nil {
			ca = inst.CA
		}
	}
	return dotident.Roots(ca, r.Env.now())
}

// Fingerprint ends a held failure when this host's identity changes (roles.Fingerprinter).
func (r *Role) Fingerprint(context.Context, any) string {
	st := r.Ident.Status()
	return st.Fingerprint + "/" + st.CAFingerprint
}

func (r *Role) Name() string { return RoleName }

// Decode validates a spec without touching the host. An enabled spec is refused unless the operator's "dot" grant is in force; that
// check is repeated on every convergence, because a grant can expire.
func (r *Role) Decode(raw []byte) (any, error) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	s := &Spec{}
	if err := dec.Decode(s); err != nil {
		return nil, fmt.Errorf("invalid unbound_dot spec: %w", err)
	}
	if !s.Enabled {
		return &Spec{Enabled: false}, nil
	}
	if !r.Restoring && !activation.Authorized("dot") {
		return nil, errors.New("DNS-over-TLS is not authorized on this host: it needs the operator's \"dot\" grant (a grant for another protocol does not count)")
	}
	name, err := dnsprobe.ValidTLSName(s.TLSName)
	if err != nil {
		return nil, fmt.Errorf("tls_name: %w", err)
	}
	s.TLSName = name
	if s.MinRemainingH == 0 {
		s.MinRemainingH = 24
	}
	if s.MinRemainingH < 1 || s.MinRemainingH > 24*30 {
		return nil, errors.New("min_remaining_hours out of range")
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
	return s, nil
}

func validName(n string) (string, error) { return dnsprobe.ValidTLSName(n) }

func specHash(s *Spec) string {
	b, _ := json.Marshal(s)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])[:12]
}

// listenAddrs are the loopback addresses the drop-in binds. ::1 only when the managed fragment already listens on it.
func (r *Role) listenAddrs() []string {
	a := []string{"127.0.0.1"}
	if b, err := os.ReadFile(r.Env.path(MainFrag)); err == nil && strings.Contains(string(b), "interface: ::1") {
		a = append(a, "::1")
	}
	return a
}

// Generate renders the drop-in. It names only loopback interfaces on Port, TLS paths inside CertDir and nothing secret.
func Generate(genDir string, addrs []string) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("%s", Marker)
	w("server:")
	for _, a := range addrs {
		w("    interface: %s@%d", a, Port)
	}
	w("    tls-port: %d", Port)
	w("    tls-service-key: \"%s/privkey.pem\"", genDir)
	w("    tls-service-pem: \"%s/fullchain.pem\"", genDir)
	return b.String()
}

func (r *Role) recordPath() string { return filepath.Join(r.StateDir, recordFile) }

func (r *Role) loadRecord() (*Record, error) {
	b, err := os.ReadFile(r.recordPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec Record
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, fmt.Errorf("the DoT record is unreadable: %w", err)
	}
	return &rec, nil
}

func (r *Role) saveRecord(rec *Record) error {
	if rec == nil {
		if err := os.Remove(r.recordPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	b, _ := json.MarshalIndent(rec, "", "  ")
	return config.WriteFileAtomic(r.recordPath(), append(b, '\n'), 0o600)
}

func (r *Role) set(f func(*statusBody)) {
	r.mu.Lock()
	f(&r.last)
	r.last.CheckedAt = r.Env.now()
	r.last.Port = Port
	r.last.Authorized = activation.Authorized("dot")
	r.last.DoHGrant = activation.Authorized("doh")
	r.last.DoQGrant = activation.Authorized("doq")
	r.last.Grant = nil
	r.last.Identity = r.Ident.Status()
	for _, g := range activation.Grants() {
		if g.Kind == "dot" {
			r.last.Grant = &grantBody{Scope: g.Scope, ID: g.ID, Expires: g.Expires}
		}
	}
	r.mu.Unlock()
}

// Status renders the status body. It holds no key and no path of a key.
func (r *Role) Status(ctx context.Context, _ any, _ roles.Common) (any, error) {
	trust := r.trust(ctx)
	r.set(func(b *statusBody) { b.Trust = trust })
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last, nil
}

func (r *Role) trust(ctx context.Context) any {
	if r.Env.Trust == nil {
		return nil
	}
	return r.Env.Trust(ctx)
}

func (r *Role) dropInOurs() (exists, ours bool, sum string) {
	b, err := os.ReadFile(r.Env.path(DropIn))
	if err != nil {
		return false, false, ""
	}
	h := sha256.Sum256(b)
	return true, strings.HasPrefix(string(b), Marker), hex.EncodeToString(h[:])
}

// Converge brings the host to the spec. It is idempotent: with nothing to change it only verifies.
func (r *Role) Converge(ctx context.Context, spec any, _ string, report roles.Reporter) (roles.Outcome, error) {
	s := spec.(*Spec)
	if err := os.MkdirAll(r.StateDir, 0o700); err != nil {
		return roles.Outcome{}, err
	}
	if r.Guard != nil {
		release, free := r.Guard()
		if !free {
			return roles.Outcome{Enabled: s.Enabled, Version: r.lastVersion()}, nil
		}
		defer release()
	}
	exists, ours, _ := r.dropInOurs()
	if exists && !ours {
		r.set(func(b *statusBody) {
			b.State, b.Message = "error", "a file named like the DoT drop-in exists and is not ours; it was left alone"
		})
		return roles.Outcome{}, roles.Deterministic(roles.ClassPolicy, "unbound_dot", errors.New("the DoT drop-in path is occupied by a file this agent did not write; nothing was changed"))
	}
	if !s.Enabled {
		r.set(func(b *statusBody) { b.Enabled = false })
		if err := r.withdraw(ctx, "DoT is not requested"); err != nil {
			return roles.Outcome{}, err
		}
		r.set(func(b *statusBody) { b.Enabled, b.State, b.Message, b.Cert, b.Listening = false, "off", "", nil, false })
		return roles.Outcome{Enabled: false}, nil
	}
	if !activation.Authorized("dot") {
		// The grant expired or was revoked after the spec was accepted: withdraw, never keep serving.
		if err := r.withdraw(ctx, "the dot authorization is not in force"); err != nil {
			return roles.Outcome{}, err
		}
		r.set(func(b *statusBody) {
			b.Enabled, b.State, b.Message, b.Listening = true, "withdrawn", "the operator's dot authorization is missing or has expired; the DoT listener was withdrawn and plain DNS is unchanged", false
		})
		return roles.Outcome{}, roles.Deterministic(roles.ClassPolicy, "unbound_dot", errors.New("the dot authorization is missing or has expired; DoT is withdrawn"))
	}
	return r.apply(ctx, s, report)
}

func (r *Role) lastVersion() string {
	rec, _ := r.loadRecord()
	if rec == nil {
		return ""
	}
	return rec.Fingerprint[:8]
}

func (r *Role) apply(ctx context.Context, s *Spec, report roles.Reporter) (roles.Outcome, error) {
	e := r.Env
	now := e.now()
	if !e.exists(MainFrag) {
		return r.fail(s, errors.New("Unbound is not installed by this agent (the managed fragment is missing); install it first"), roles.ClassPrerequisite)
	}
	plain, perr := r.plainPort(ctx)
	if perr != nil {
		return r.fail(s, perr, roles.ClassPrerequisite)
	}
	rec, _ := r.loadRecord() // an unreadable record is rebuilt from the files below, never trusted and never a reason to stop
	exists, ours, _ := r.dropInOurs()
	inst := r.installed()
	withdrew := false
	if exists && ours && (inst == nil || !inst.Own || !inst.Info.NotAfter.After(now)) {
		// The certificate the running configuration names is unreadable or has expired: fail closed, then carry on as a fresh install if
		// the store has a valid certificate.
		why := "the installed certificate has expired"
		if inst == nil {
			why = "the installed certificate copy is missing or unreadable"
		} else if !inst.Own {
			why = "the installed certificate is not this host's own private certificate"
		}
		if werr := r.withdraw(ctx, why); werr != nil {
			return roles.Outcome{}, werr
		}
		r.set(func(b *statusBody) {
			b.Enabled, b.State, b.Listening, b.Cert, b.Message = true, "withdrawn", false, nil, "DoT was withdrawn: "+why
		})
		exists, ours, inst, rec, withdrew = false, false, nil, nil, true
	}
	gen, gerr := r.Ident.Certs().Live()
	if gerr != nil {
		// The store is missing or unreadable. What is installed keeps serving only until its own expiry (checked above on every pass);
		// nothing new is installed and nothing is guessed.
		if inst != nil {
			if rec == nil {
				rec = &Record{Fingerprint: inst.Info.Fingerprint, GenDir: inst.GenDir, TLSName: s.TLSName, NotAfter: inst.Info.NotAfter, InstalledAt: now}
				_ = r.saveRecord(rec)
			}
			if err := r.verify(ctx, s, plain); err != nil {
				return r.fail(s, fmt.Errorf("the certificate store is unavailable and the DoT listener is not verified: %v", err), roles.ClassRejected)
			}
			days := int(inst.Info.NotAfter.Sub(now).Hours() / 24)
			r.set(func(b *statusBody) {
				b.Enabled, b.State, b.TLSName, b.Listening, b.PlainOK, b.PlainPort = true, "warning", s.TLSName, true, true, plain
				b.Message = fmt.Sprintf("the certificate store is missing or unreadable; the installed certificate keeps serving until it expires on %s", inst.Info.NotAfter.UTC().Format(time.RFC3339))
				b.Cert = &certBody{Fingerprint: inst.Info.Fingerprint, NotAfter: inst.Info.NotAfter, DaysLeft: days}
			})
			return roles.Outcome{Enabled: true, Version: specHash(s) + "-" + inst.Info.Fingerprint[:8]}, nil
		}
		return r.fail(s, errors.New("this host has no DoT certificate of its own yet; the manager issues one on its next pass"), roles.ClassPrerequisite)
	}
	certPEM, e1 := os.ReadFile(gen.CertPath())
	keyPEM, e2 := os.ReadFile(gen.KeyPath())
	if e1 != nil || e2 != nil {
		return r.fail(s, errors.New("the stored certificate generation cannot be read"), roles.ClassCertificate)
	}
	// The minimum remaining validity decides whether a NEW certificate may be installed. The one already installed is judged by its own expiry
	// (withdrawn when it has passed), so a certificate that was acceptable at install does not turn into an error while it is still valid.
	minRemaining := time.Duration(s.MinRemainingH) * time.Hour
	if cand, serr := certstore.Structural(certPEM, keyPEM); serr == nil && inst != nil && inst.Info.Fingerprint == cand.Fingerprint {
		minRemaining = time.Second // not zero: zero means the default of one hour
	}
	_, info, reason, verr := certstore.Validate(certPEM, keyPEM, certstore.Policy{
		Name: s.TLSName, Roots: r.roots(), Now: now, MinRemaining: minRemaining,
	})
	if verr != nil {
		// A bad or too-short certificate never replaces a good one that is still valid (an expired one was withdrawn above).
		err := fmt.Errorf("the stored certificate is not acceptable for %s: %s: %v", s.TLSName, reason, verr)
		if withdrew {
			// DoT was just taken down because the installed certificate expired, and the store has nothing valid to put back
			r.set(func(b *statusBody) {
				b.Enabled, b.State, b.Message = true, "withdrawn", "DoT was withdrawn: the installed certificate expired and the store has no valid replacement ("+err.Error()+")"
			})
			return roles.Outcome{}, roles.Deterministic(roles.ClassCertificate, "unbound_dot", err)
		}
		return r.fail(s, err, roles.ClassCertificate)
	}
	gid, gerr2 := e.gid()
	if gerr2 != nil {
		return r.fail(s, gerr2, roles.ClassPrerequisite)
	}
	genDir := CertDir + "/gen-" + info.Fingerprint[:12]
	want := Generate(genDir, r.listenAddrs())
	cur, _ := os.ReadFile(e.path(DropIn))
	if rec == nil && inst != nil {
		rec = &Record{Fingerprint: inst.Info.Fingerprint, GenDir: inst.GenDir, TLSName: s.TLSName, NotAfter: inst.Info.NotAfter, InstalledAt: now}
		_ = r.saveRecord(rec)
	}
	steady := ours && inst != nil && string(cur) == want && inst.Info.Fingerprint == info.Fingerprint && rec != nil && rec.TLSName == s.TLSName && r.filesIntact(genDir, certPEM, keyPEM)
	if !steady {
		report("configuring", "staging the DoT certificate and drop-in")
		if err := r.change(ctx, s, rec, info, certPEM, keyPEM, genDir, want, gid, plain, exists && ours); err != nil {
			return roles.Outcome{}, err
		}
	} else if err := r.verify(ctx, s, plain); err != nil {
		// a steady pass verifies too: a listener that stopped, or a certificate that no longer verifies, is noticed here
		return r.fail(s, fmt.Errorf("the DoT listener is not verified: %v", err), roles.ClassRejected)
	}
	days := int(info.NotAfter.Sub(now).Hours() / 24)
	state, msg := "ready", ""
	switch {
	case days <= s.CriticalDays:
		state, msg = "critical", fmt.Sprintf("the DoT certificate expires in %d days; renew it", days)
	case days <= s.WarnDays:
		state, msg = "warning", fmt.Sprintf("the DoT certificate expires in %d days", days)
	}
	r.set(func(b *statusBody) {
		b.Enabled, b.State, b.TLSName, b.Listening, b.PlainOK, b.PlainPort, b.EffectiveOK, b.Message, b.RolledBack = true, state, s.TLSName, true, true, plain, true, msg, false
		b.Cert = &certBody{Fingerprint: info.Fingerprint, NotAfter: info.NotAfter, DaysLeft: days}
	})
	return roles.Outcome{Enabled: true, Version: specHash(s) + "-" + info.Fingerprint[:8]}, nil
}

func (e Env) exists(p string) bool {
	_, err := os.Lstat(e.path(p))
	return err == nil
}

// installedCert is what the running configuration actually names: read from the drop-in and the files it points at, never from a record.
type installedCert struct {
	Info   certstore.Info
	GenDir string
	CA     *x509.Certificate // the CA in the installed chain, or nil
	Own    bool              // that CA is a private one limited to a local namespace
}

var pemRe = regexp.MustCompile(`(?m)^\s*tls-service-pem:\s*"([^"]+)"`)
var keyRe = regexp.MustCompile(`(?m)^\s*tls-service-key:\s*"([^"]+)"`)

func (r *Role) installed() *installedCert {
	b, err := os.ReadFile(r.Env.path(DropIn))
	if err != nil || !strings.HasPrefix(string(b), Marker) {
		return nil
	}
	pm, km := pemRe.FindStringSubmatch(string(b)), keyRe.FindStringSubmatch(string(b))
	if pm == nil || km == nil || !strings.HasPrefix(pm[1], CertDir+"/") || !strings.HasPrefix(km[1], CertDir+"/") {
		return nil
	}
	c, e1 := os.ReadFile(r.Env.path(pm[1]))
	k, e2 := os.ReadFile(r.Env.path(km[1]))
	if e1 != nil || e2 != nil {
		return nil
	}
	info, err := certstore.Structural(c, k)
	if err != nil {
		return nil
	}
	ic := &installedCert{Info: info, GenDir: filepath.Dir(pm[1]), CA: dotident.ChainCA(c)}
	if ic.CA != nil {
		_, cerr := dotident.CheckCA(ic.CA, ic.CA.NotBefore)
		ic.Own = cerr == nil
	}
	return ic
}

// filesIntact says whether the installed copy equals the validated generation (a changed or damaged copy is rewritten).
func (r *Role) filesIntact(genDir string, certPEM, keyPEM []byte) bool {
	c, e1 := os.ReadFile(r.Env.path(genDir + "/fullchain.pem"))
	k, e2 := os.ReadFile(r.Env.path(genDir + "/privkey.pem"))
	return e1 == nil && e2 == nil && string(c) == string(certPEM) && string(k) == string(keyPEM)
}

func (r *Role) fail(s *Spec, err error, class roles.FailureClass) (roles.Outcome, error) {
	r.set(func(b *statusBody) { b.Enabled, b.State, b.Message, b.TLSName = true, "error", err.Error(), s.TLSName })
	if class != "" {
		return roles.Outcome{}, roles.Deterministic(class, "unbound_dot", err)
	}
	return roles.Outcome{}, err
}

// ---- the effective configuration -------------------------------------------------------------------------------------------

func unquote(s string) string { return strings.Trim(strings.TrimSpace(s), `"'`) }

// option asks unbound-checkconf for the effective value(s) of one option of the given main configuration.
func (r *Role) option(ctx context.Context, main, name string) ([]string, error) {
	out, _, err := r.Env.Run.Run(ctx, "unbound-checkconf", "-o", name, main)
	if err != nil {
		return nil, err
	}
	var vals []string
	for _, l := range strings.Split(string(out), "\n") {
		if l = unquote(l); l != "" {
			vals = append(vals, l)
		}
	}
	return vals, nil
}

// plainPort is the port the plain resolver really listens on, from the effective configuration. Port 53 (the default when nothing sets
// a port) is refused: that would be AdGuard Home's port.
func (r *Role) plainPort(ctx context.Context) (int, error) {
	if !r.Env.exists(MainConf) {
		return 0, errors.New("the main Unbound configuration is missing")
	}
	v, err := r.option(ctx, r.Env.path(MainConf), "port")
	if err != nil || len(v) != 1 {
		return 0, fmt.Errorf("the effective plain DNS port could not be read: %v", err)
	}
	n, err := strconv.Atoi(v[0])
	if err != nil || n == 53 || n < 1024 || n > 65535 || n == Port {
		return 0, fmt.Errorf("the effective plain DNS port %q is not acceptable for this role", v[0])
	}
	return n, nil
}

// effectiveCheck validates the WHOLE configuration Unbound would run with (every file the main configuration includes, not only ours) and
// the options this role depends on: our certificate and key win over any other setting, TLS is on port 8535, every interface is loopback and
// none is port 53, and the DoT interface is present.
func (r *Role) effectiveCheck(ctx context.Context, main, pem, key string) error {
	if _, _, err := r.Env.Run.Run(ctx, "unbound-checkconf", main); err != nil {
		return fmt.Errorf("the effective configuration is not valid: %v", err)
	}
	one := func(name, want string) error {
		v, err := r.option(ctx, main, name)
		if err != nil {
			return fmt.Errorf("%s could not be read: %v", name, err)
		}
		if len(v) != 1 || v[0] != want {
			return fmt.Errorf("the effective %s is %v, not %q: another setting overrides the DoT file", name, v, want)
		}
		return nil
	}
	for _, c := range [][2]string{{"tls-port", strconv.Itoa(Port)}, {"tls-service-pem", pem}, {"tls-service-key", key}} {
		if err := one(c[0], c[1]); err != nil {
			return err
		}
	}
	ifs, err := r.option(ctx, main, "interface")
	if err != nil {
		return err
	}
	found := false
	for _, v := range ifs {
		host, port := v, 0
		if i := strings.LastIndex(v, "@"); i >= 0 {
			host = v[:i]
			port, _ = strconv.Atoi(v[i+1:])
		}
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("the effective configuration has a non-loopback interface %q", v)
		}
		if port == 53 {
			return fmt.Errorf("the effective configuration has an interface on port 53 (%q)", v)
		}
		if port == Port {
			found = true
		}
	}
	if !found {
		return fmt.Errorf("the effective configuration has no interface on port %d", Port)
	}
	return nil
}

// stagedMain builds a throw-away copy of the main configuration whose include directory holds the current conf.d files plus the staged DoT
// file, so the check sees exactly the combination that would run.
func (r *Role) stagedMain(dropIn, stagedGenDir, genDir string) (main string, cleanup func(), err error) {
	e := r.Env
	raw, err := os.ReadFile(e.path(MainConf))
	if err != nil {
		return "", nil, fmt.Errorf("the main Unbound configuration cannot be read: %v", err)
	}
	if !strings.Contains(string(raw), ConfDir) {
		return "", nil, errors.New("the main Unbound configuration does not include the managed conf.d directory, so a DoT file there would not take effect")
	}
	tmp, err := os.MkdirTemp(r.StateDir, "dotcheck-")
	if err != nil {
		return "", nil, err
	}
	cleanup = func() { _ = os.RemoveAll(tmp) }
	confd := filepath.Join(tmp, "conf.d")
	if err := os.MkdirAll(confd, 0o700); err != nil {
		cleanup()
		return "", nil, err
	}
	ents, _ := os.ReadDir(e.path(ConfDir))
	for _, de := range ents {
		if de.IsDir() || de.Name() == DropInName || !strings.HasSuffix(de.Name(), ".conf") {
			continue
		}
		b, rerr := os.ReadFile(filepath.Join(e.path(ConfDir), de.Name()))
		if rerr != nil {
			cleanup()
			return "", nil, rerr
		}
		if werr := os.WriteFile(filepath.Join(confd, de.Name()), b, 0o600); werr != nil {
			cleanup()
			return "", nil, werr
		}
	}
	if err := os.WriteFile(filepath.Join(confd, DropInName), []byte(strings.ReplaceAll(dropIn, genDir, stagedGenDir)), 0o600); err != nil {
		cleanup()
		return "", nil, err
	}
	main = filepath.Join(tmp, "unbound.conf")
	if err := os.WriteFile(main, []byte(strings.ReplaceAll(string(raw), ConfDir, confd)), 0o600); err != nil {
		cleanup()
		return "", nil, err
	}
	return main, cleanup, nil
}

// ---- change, verify, rollback, withdraw ------------------------------------------------------------------------------------

// change stages, installs, restarts and verifies; on any failure it puts the previous state back and proves it.
func (r *Role) change(ctx context.Context, s *Spec, rec *Record, info certstore.Info, certPEM, keyPEM []byte, genDir, want string, gid, plain int, hadDropIn bool) error {
	e := r.Env
	var prevDrop []byte
	if hadDropIn {
		prevDrop, _ = os.ReadFile(e.path(DropIn))
	}
	dir := e.path(genDir)
	made := false
	if _, err := os.Lstat(dir); err != nil {
		made = true
	}
	cleanNew := func() {
		if made {
			_ = os.RemoveAll(dir)
		}
	}
	if err := writeGen(dir, certPEM, keyPEM, gid, e); err != nil {
		cleanNew()
		return roles.Deterministic(roles.ClassCertificate, "unbound_dot", fmt.Errorf("the certificate copy could not be staged: %v", err))
	}
	// the effective configuration with our file in place, checked before anything live changes
	main, cleanup, err := r.stagedMain(want, dir, genDir)
	if err != nil {
		cleanNew()
		return roles.Deterministic(roles.ClassRejected, "unbound_dot", err)
	}
	cerr := r.effectiveCheck(ctx, main, dir+"/fullchain.pem", dir+"/privkey.pem")
	cleanup()
	if cerr != nil {
		cleanNew()
		return roles.Deterministic(roles.ClassRejected, "unbound_dot", fmt.Errorf("unbound-checkconf refused the effective configuration: %v", cerr))
	}
	if err := config.WriteFileAtomic(e.path(DropIn), []byte(want), 0o644); err != nil {
		cleanNew()
		return err
	}
	ferr := r.restart(ctx)
	if ferr == nil {
		ferr = r.verify(ctx, s, plain)
	}
	if ferr == nil {
		// the configuration Unbound is now running with, checked again the same way
		ferr = r.effectiveCheck(ctx, e.path(MainConf), genDir+"/fullchain.pem", genDir+"/privkey.pem")
	}
	if ferr != nil {
		rbErr := r.rollback(ctx, rec, prevDrop, hadDropIn, dir, made, plain)
		msg := fmt.Sprintf("the new DoT configuration failed (%v); the previous state was restored and verified", ferr)
		if rbErr != nil {
			msg = fmt.Sprintf("the new DoT configuration failed (%v) AND the rollback could not be verified (%v): check Unbound on this host now", ferr, rbErr)
		}
		r.set(func(b *statusBody) { b.Enabled, b.State, b.Message, b.RolledBack = true, "error", msg, rbErr == nil })
		return roles.Deterministic(roles.ClassRejected, "unbound_dot", errors.New(msg))
	}
	nr := &Record{Fingerprint: info.Fingerprint, GenDir: genDir, TLSName: s.TLSName, NotAfter: info.NotAfter, InstalledAt: e.now()}
	if rec != nil && rec.GenDir != genDir {
		nr.Previous = rec.GenDir
	} else if rec != nil {
		nr.Previous = rec.Previous
	}
	h := sha256.Sum256([]byte(want))
	nr.DropInSHA = hex.EncodeToString(h[:])
	if err := r.saveRecord(nr); err != nil {
		return err
	}
	r.prune(nr)
	return nil
}

// rollback puts the previous drop-in (or none) back, restarts, and PROVES it: what is on disk is what was there before, the new copy is gone,
// plain DNS resolves, and the DoT port is closed (no previous DoT) or serves the previous certificate (a previous DoT).
func (r *Role) rollback(ctx context.Context, rec *Record, prevDrop []byte, hadDropIn bool, newDir string, madeNew bool, plain int) error {
	e := r.Env
	if hadDropIn {
		if err := config.WriteFileAtomic(e.path(DropIn), prevDrop, 0o644); err != nil {
			return fmt.Errorf("the previous drop-in could not be written back: %v", err)
		}
	} else if err := os.Remove(e.path(DropIn)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("the new drop-in could not be removed: %v", err)
	}
	if madeNew {
		_ = os.RemoveAll(newDir)
	}
	// read back what was written
	now, rerr := os.ReadFile(e.path(DropIn))
	switch {
	case hadDropIn && (rerr != nil || string(now) != string(prevDrop)):
		return errors.New("the drop-in on disk is not the previous one after the rollback")
	case !hadDropIn && rerr == nil:
		return errors.New("a DoT drop-in is still on disk after the rollback")
	}
	if madeNew {
		if _, err := os.Lstat(newDir); err == nil {
			return errors.New("the new certificate copy is still on disk after the rollback")
		}
	}
	if err := r.restart(ctx); err != nil {
		return fmt.Errorf("Unbound did not restart after the rollback: %v", err)
	}
	if err := r.plainResolves(ctx, plain); err != nil {
		return err
	}
	if !hadDropIn {
		return r.listenerClosed(ctx)
	}
	name := ""
	if rec != nil {
		name = rec.TLSName
	}
	if name == "" {
		return errors.New("the previous DoT configuration cannot be verified: its name is not recorded")
	}
	return r.verifyDoT(ctx, &Spec{TLSName: name})
}

func (r *Role) restart(ctx context.Context) error {
	if _, _, err := r.Env.Run.Run(ctx, "systemctl", "restart", "unbound"); err != nil {
		return err
	}
	for i := 0; i < 15; i++ {
		out, _, _ := r.Env.Run.Run(ctx, "systemctl", "is-active", "unbound")
		if strings.TrimSpace(string(out)) == "active" {
			return nil
		}
		r.Env.sleep(time.Second)
	}
	return errors.New("Unbound did not become active after the restart")
}

// plainResolves proves the plain resolver answers a real recursive question (a response with an address), not just an open port.
func (r *Role) plainResolves(ctx context.Context, port int) error {
	var last error
	for i := 0; i < 4; i++ {
		rc, ips, err := r.Env.query(ctx, "127.0.0.1:"+strconv.Itoa(port), "a.root-servers.net.", typeA)
		if err == nil && rc == 0 && len(ips) > 0 {
			return nil
		}
		if err == nil {
			err = fmt.Errorf("response code %d with %d addresses", rc, len(ips))
		}
		last = err
		r.Env.sleep(time.Second)
	}
	return fmt.Errorf("plain DNS on port %d does not resolve: %v", port, last)
}

// listenerClosed proves nothing accepts connections on the DoT port on any configured address.
func (r *Role) listenerClosed(ctx context.Context) error {
	for _, a := range r.listenAddrs() {
		addr := net.JoinHostPort(a, strconv.Itoa(Port))
		open := true
		for i := 0; i < 4 && open; i++ {
			if err := r.Env.dial(ctx, addr); err != nil {
				open = false
				break
			}
			r.Env.sleep(time.Second)
		}
		if open {
			return fmt.Errorf("%s still accepts connections", addr)
		}
	}
	return nil
}

func (r *Role) verifyDoT(ctx context.Context, s *Spec) error {
	e := r.Env
	for _, a := range r.listenAddrs() {
		addr := net.JoinHostPort(a, strconv.Itoa(Port))
		var err error
		for i := 0; i < 5; i++ { // a restarting daemon needs a moment
			if err = e.dial(ctx, addr); err == nil {
				break
			}
			e.sleep(time.Second)
		}
		if err != nil {
			return fmt.Errorf("nothing listens on %s: %v", addr, err)
		}
	}
	if err := e.handshake("127.0.0.1:"+strconv.Itoa(Port), s.TLSName, r.roots()); err != nil {
		return fmt.Errorf("the DoT handshake with certificate and name verification failed: %v", err)
	}
	return nil
}

// verify proves, in this order: plain DNS still resolves, the DoT port accepts connections on every configured loopback address, and a full
// DNS-over-TLS exchange succeeds with the chain and the host name verified.
func (r *Role) verify(ctx context.Context, s *Spec, plain int) error {
	if err := r.plainResolves(ctx, plain); err != nil {
		return err
	}
	return r.verifyDoT(ctx, s)
}

func writeGen(dir string, certPEM, keyPEM []byte, gid int, e Env) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0o750); err != nil {
		return err
	}
	if err := e.chown(filepath.Dir(dir), gid); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		return err
	}
	if err := e.chown(dir, gid); err != nil {
		return err
	}
	for name, b := range map[string][]byte{"fullchain.pem": certPEM, "privkey.pem": keyPEM} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o640); err != nil {
			return err
		}
		if err := os.Chmod(p, 0o640); err != nil {
			return err
		}
		if err := e.chown(p, gid); err != nil {
			return err
		}
	}
	return nil
}

// withdraw removes the DoT drop-in and its certificate copies and PROVES the result: the file is gone, the DoT port is closed on every
// address and plain DNS resolves. It does nothing when there is nothing of ours to remove, so it can run on every pass.
func (r *Role) withdraw(ctx context.Context, why string) error {
	rec, _ := r.loadRecord()
	exists, ours, _ := r.dropInOurs()
	if !exists && rec == nil {
		if _, err := os.Lstat(r.Env.path(CertDir)); err != nil {
			return nil
		}
	}
	if exists && !ours {
		return nil
	}
	if exists {
		if err := os.Remove(r.Env.path(DropIn)); err != nil {
			return err
		}
		if _, err := os.Lstat(r.Env.path(DropIn)); err == nil {
			return roles.Deterministic(roles.ClassRejected, "unbound_dot", fmt.Errorf("DoT was withdrawn (%s) but the drop-in is still on disk", why))
		}
		plain, perr := r.plainPort(ctx)
		if err := r.restart(ctx); err != nil {
			return roles.Deterministic(roles.ClassRejected, "unbound_dot", fmt.Errorf("DoT was withdrawn (%s) but Unbound did not restart cleanly: %v", why, err))
		}
		if perr != nil {
			return roles.Deterministic(roles.ClassRejected, "unbound_dot", fmt.Errorf("DoT was withdrawn (%s) but plain DNS cannot be checked: %v", why, perr))
		}
		if err := r.plainResolves(ctx, plain); err != nil {
			return roles.Deterministic(roles.ClassRejected, "unbound_dot", fmt.Errorf("DoT was withdrawn (%s) but %v", why, err))
		}
		if err := r.listenerClosed(ctx); err != nil {
			return roles.Deterministic(roles.ClassRejected, "unbound_dot", fmt.Errorf("DoT was withdrawn (%s) but the listener is not closed: %v", why, err))
		}
		r.set(func(b *statusBody) { b.Closed, b.PlainPort, b.PlainOK = true, plain, true })
	}
	_ = os.RemoveAll(r.Env.path(CertDir))
	return r.saveRecord(nil)
}

// prune keeps the current generation and the previous one (the last known good) and removes every other copy.
func (r *Role) prune(rec *Record) {
	ents, err := os.ReadDir(r.Env.path(CertDir))
	if err != nil {
		return
	}
	keep := map[string]bool{filepath.Base(rec.GenDir): true}
	if rec.Previous != "" {
		keep[filepath.Base(rec.Previous)] = true
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, n := range names {
		if strings.HasPrefix(n, "gen-") && !keep[n] {
			_ = os.RemoveAll(filepath.Join(r.Env.path(CertDir), n))
		}
	}
}
