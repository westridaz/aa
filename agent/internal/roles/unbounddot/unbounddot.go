// Package unbounddot is the local DNS-over-TLS listener of the managed Unbound (R6.3 C6).
//
// What it is: a separate drop-in file (91-adguard-admin-dot.conf) that makes the managed Unbound also answer DNS-over-TLS on
// 127.0.0.1 and ::1, port 8535 only, with a certificate that comes from the agent's certstore. Plain DNS on 5335 is not touched and is
// verified again after every change.
//
// What gates it, three independent things (the R6.3 rule, never conflated):
//   - the build: the certificates role stays locked (certificates.Available is false); this package never changes it;
//   - the operator: a "dot" grant in the activation store (scope, expiry). Without one the role refuses to enable; when it expires
//     the listener is withdrawn. A "dot" grant says nothing about "doh" or "doq";
//   - the host: a valid certificate generation for the DoT name in the store, Unbound installed by this agent, a working restart.
//
// Certificates. The role reads the live generation of the certstore (a validated, root-only copy, never the receiver's files),
// validates it again for the DoT name against the system trust store (chain, host name, key match, expiry margin), and only then
// copies it into /etc/unbound/adguard-admin-dot/gen-<fingerprint>/ for the Unbound daemon, which drops privileges and cannot read the
// store. The copy is root:unbound 0750 / 0640. No TLS verification is ever skipped, here or by the probe that follows.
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
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"adguard-admin/agent/internal/activation"
	"adguard-admin/agent/internal/certstore"
	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/dnsprobe"
	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/roles"
)

// Fixed by design: the DoT listener is loopback-only on this port, and plain DNS is on PlainPort.
const (
	RoleName  = "unbound_dot"
	Port      = 8535
	PlainPort = 5335

	ConfDir  = "/etc/unbound/unbound.conf.d"
	DropIn   = ConfDir + "/91-adguard-admin-dot.conf"
	MainFrag = ConfDir + "/90-adguard-admin.conf"
	CertDir  = "/etc/unbound/adguard-admin-dot"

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
	// Roots are the trust anchors of the strict verification. nil is the system trust store, which is what production always uses.
	Roots *x509.CertPool
	// GID looks up the Unbound service group.
	GID   func() (int, error)
	Chown func(path string, uid, gid int) error
	// Dial checks that a TCP port accepts connections.
	Dial func(ctx context.Context, addr string) error
	// Handshake does a DoT exchange with full chain and name verification.
	Handshake func(addr, name string, roots *x509.CertPool) error
	Sleep     func(time.Duration)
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
	// Guard keeps this role away from an Unbound configuration change that is in flight (same contract as the unbound role).
	Guard func() (func(), bool)

	mu   sync.Mutex
	last statusBody
}

type statusBody struct {
	Authorized bool       `json:"authorized"` // the "dot" grant only; doh and doq are reported separately and never follow it
	DoHGrant   bool       `json:"doh_authorized"`
	DoQGrant   bool       `json:"doq_authorized"`
	Enabled    bool       `json:"enabled"`
	State      string     `json:"state"` // off, ready, warning, critical, withdrawn, error
	Port       int        `json:"port"`
	TLSName    string     `json:"tls_name,omitempty"`
	Cert       *certBody  `json:"certificate,omitempty"`
	Listening  bool       `json:"listening"`
	PlainOK    bool       `json:"plain_dns_ok"`
	Message    string     `json:"message,omitempty"`
	RolledBack bool       `json:"rolled_back,omitempty"`
	CheckedAt  time.Time  `json:"checked_at,omitempty"`
	Grant      *grantBody `json:"grant,omitempty"`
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
	return &Role{Env: env, Dirs: d, StateDir: stateDir}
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
	if !activation.Authorized("dot") {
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
	for _, g := range activation.Grants() {
		if g.Kind == "dot" {
			r.last.Grant = &grantBody{Scope: g.Scope, ID: g.ID, Expires: g.Expires}
		}
	}
	r.mu.Unlock()
}

// Status renders the status body. It holds no key and no path of a key.
func (r *Role) Status(_ context.Context, _ any, _ roles.Common) (any, error) {
	r.set(func(*statusBody) {})
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last, nil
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
	now := r.Env.now()
	if !r.Env.exists(MainFrag) {
		return r.fail(s, errors.New("Unbound is not installed by this agent (the managed fragment is missing); install it first"), roles.ClassPrerequisite)
	}
	st := &certstore.Store{Dir: r.Dirs.Certs()}
	gen, err := st.Live()
	if err != nil {
		return r.fail(s, errors.New("there is no valid certificate generation in the store; enable the certificates role and let it promote one first"), roles.ClassPrerequisite)
	}
	certPEM, e1 := os.ReadFile(gen.CertPath())
	keyPEM, e2 := os.ReadFile(gen.KeyPath())
	if e1 != nil || e2 != nil {
		return r.fail(s, errors.New("the stored certificate generation cannot be read"), roles.ClassCertificate)
	}
	rec, rerr := r.loadRecord()
	if rerr != nil {
		return r.fail(s, rerr, "")
	}
	_, info, reason, verr := certstore.Validate(certPEM, keyPEM, certstore.Policy{
		Name: s.TLSName, Roots: r.Env.Roots, Now: now, MinRemaining: time.Duration(s.MinRemainingH) * time.Hour,
	})
	if verr != nil {
		// A bad or too-short certificate never replaces a good one. But if what is installed has itself run out, withdraw.
		if rec != nil && !rec.NotAfter.After(now) {
			if werr := r.withdraw(ctx, "the installed certificate has expired and no valid replacement exists"); werr != nil {
				return roles.Outcome{}, werr
			}
			r.set(func(b *statusBody) {
				b.Enabled, b.State, b.Listening, b.Cert = true, "withdrawn", false, nil
				b.Message = "the certificate expired and no valid replacement is in the store (" + reason + "); the DoT listener was withdrawn, plain DNS is unchanged"
			})
			return roles.Outcome{}, roles.Deterministic(roles.ClassCertificate, "unbound_dot", fmt.Errorf("certificate: %s: %v; DoT is withdrawn", reason, verr))
		}
		return r.fail(s, fmt.Errorf("the stored certificate is not acceptable for %s: %s: %v", s.TLSName, reason, verr), roles.ClassCertificate)
	}
	gid, gerr := r.Env.gid()
	if gerr != nil {
		return r.fail(s, gerr, roles.ClassPrerequisite)
	}
	fp12 := info.Fingerprint[:12]
	genDir := CertDir + "/gen-" + fp12
	want := Generate(genDir, r.listenAddrs())
	_, ours, sum := r.dropInOurs()
	cur, _ := os.ReadFile(r.Env.path(DropIn))
	steady := rec != nil && ours && string(cur) == want && rec.Fingerprint == info.Fingerprint && rec.TLSName == s.TLSName && r.filesIntact(genDir, certPEM, keyPEM)
	if !steady {
		report("configuring", "staging the DoT certificate and drop-in")
		if err := r.change(ctx, s, rec, info, certPEM, keyPEM, genDir, want, gid, sum, ours); err != nil {
			return roles.Outcome{}, err
		}
	} else if err := r.verify(ctx, s); err != nil {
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
		b.Enabled, b.State, b.TLSName, b.Listening, b.PlainOK, b.Message, b.RolledBack = true, state, s.TLSName, true, true, msg, false
		b.Cert = &certBody{Fingerprint: info.Fingerprint, NotAfter: info.NotAfter, DaysLeft: days}
	})
	return roles.Outcome{Enabled: true, Version: specHash(s) + "-" + info.Fingerprint[:8]}, nil
}

func (e Env) exists(p string) bool {
	_, err := os.Lstat(e.path(p))
	return err == nil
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

// change stages, installs, restarts and verifies; on any failure it puts the previous state back.
func (r *Role) change(ctx context.Context, s *Spec, rec *Record, info certstore.Info, certPEM, keyPEM []byte, genDir, want string, gid int, prevSum string, hadDropIn bool) error {
	e := r.Env
	var prevDrop []byte
	if hadDropIn {
		prevDrop, _ = os.ReadFile(e.path(DropIn))
	}
	// 1. the certificate copy, in its own generation directory: the running Unbound's files are never overwritten
	dir := e.path(genDir)
	made := false
	if _, err := os.Lstat(dir); err != nil {
		made = true
	}
	if err := writeGen(dir, certPEM, keyPEM, gid, e); err != nil {
		if made {
			_ = os.RemoveAll(dir)
		}
		return roles.Deterministic(roles.ClassCertificate, "unbound_dot", fmt.Errorf("the certificate copy could not be staged: %v", err))
	}
	// 2. check the drop-in on its own before anything live changes
	if err := r.checkconf(ctx, want, dir, genDir); err != nil {
		if made {
			_ = os.RemoveAll(dir)
		}
		return roles.Deterministic(roles.ClassRejected, "unbound_dot", fmt.Errorf("unbound-checkconf refused the DoT configuration: %v", err))
	}
	// 3. publish and restart
	if err := config.WriteFileAtomic(e.path(DropIn), []byte(want), 0o644); err != nil {
		if made {
			_ = os.RemoveAll(dir)
		}
		return err
	}
	var ferr error
	if ferr = r.restart(ctx); ferr == nil {
		ferr = r.verify(ctx, s)
	}
	if ferr != nil {
		// rollback: the previous drop-in (or none), restart, and prove plain DNS is back
		if hadDropIn {
			_ = config.WriteFileAtomic(e.path(DropIn), prevDrop, 0o644)
		} else {
			_ = os.Remove(e.path(DropIn))
		}
		if made {
			_ = os.RemoveAll(dir)
		}
		rbErr := r.restart(ctx)
		if rbErr == nil {
			rbErr = e.dial(ctx, "127.0.0.1:"+strconv.Itoa(PlainPort))
		}
		msg := fmt.Sprintf("the new DoT configuration failed (%v); the previous state was restored", ferr)
		if rbErr != nil {
			msg = fmt.Sprintf("the new DoT configuration failed (%v) AND the rollback could not be verified (%v): check Unbound on this host now", ferr, rbErr)
		}
		r.set(func(b *statusBody) { b.Enabled, b.State, b.Message, b.RolledBack = true, "error", msg, rbErr == nil })
		return roles.Deterministic(roles.ClassRejected, "unbound_dot", errors.New(msg))
	}
	// 4. record, keep the previous generation as last known good, prune the rest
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

// checkconf checks the drop-in alone, in a standalone configuration that does not need the package's user or trust anchor.
func (r *Role) checkconf(ctx context.Context, dropIn, dir, genDir string) error {
	staged := "server:\n    username: \"\"\n    chroot: \"\"\n    directory: \"/\"\n    pidfile: \"\"\n" + strings.TrimPrefix(dropIn, Marker+"\nserver:\n")
	// the file must be checked against the real copy: point the staged paths at the staging root
	staged = strings.ReplaceAll(staged, genDir, dir)
	tmp, err := os.MkdirTemp(r.StateDir, "dotcheck-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	p := filepath.Join(tmp, "staged.conf")
	if err := os.WriteFile(p, []byte(staged), 0o600); err != nil {
		return err
	}
	_, _, err = r.Env.Run.Run(ctx, "unbound-checkconf", p)
	return err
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

// verify proves, in this order: plain DNS still accepts connections, the DoT port accepts connections on every configured loopback
// address, and a full DNS-over-TLS exchange succeeds with the chain and the host name verified.
func (r *Role) verify(ctx context.Context, s *Spec) error {
	e := r.Env
	if err := e.dial(ctx, "127.0.0.1:"+strconv.Itoa(PlainPort)); err != nil {
		return fmt.Errorf("plain DNS on %d does not answer: %v", PlainPort, err)
	}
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
	if err := e.handshake("127.0.0.1:"+strconv.Itoa(Port), s.TLSName, e.Roots); err != nil {
		return fmt.Errorf("the DoT handshake with certificate and name verification failed: %v", err)
	}
	return nil
}

// withdraw removes the DoT drop-in and its certificate copies and proves plain DNS afterwards. It does nothing when there is nothing
// of ours to remove, so it can run on every pass.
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
		if err := r.restart(ctx); err != nil {
			return roles.Deterministic(roles.ClassRejected, "unbound_dot", fmt.Errorf("DoT was withdrawn (%s) but Unbound did not restart cleanly: %v", why, err))
		}
		if err := r.Env.dial(ctx, "127.0.0.1:"+strconv.Itoa(PlainPort)); err != nil {
			return roles.Deterministic(roles.ClassRejected, "unbound_dot", fmt.Errorf("DoT was withdrawn (%s) but plain DNS on %d does not answer: %v", why, PlainPort, err))
		}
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
