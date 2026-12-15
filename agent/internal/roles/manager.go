// Package roles holds the desired-state machinery shared by every role: a spec
// arrives over the API, is validated and persisted, and a per-role goroutine
// converges the host toward it, now and again every 30 seconds.
package roles

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"adguard-admin/agent/internal/canon"
	"adguard-admin/agent/internal/config"
)

// ConvergeInterval is how often each role re-checks the host when idle.
var ConvergeInterval = 30 * time.Second

// Reporter lets a role publish intermediate states while it works.
type Reporter func(state, message string)

// Outcome is what a successful converge reports back.
type Outcome struct {
	Version string
	Enabled bool
}

// Common is the status every role shares.
type Common struct {
	State       string `json:"state"`
	DesiredHash string `json:"desired_hash"`
	AppliedHash string `json:"applied_hash"`
	Version     string `json:"version"`
	Message     string `json:"message"`
	LastChange  string `json:"last_change"`
	// Retry is set only while a deterministic failure is being held (R6.2.2).
	Retry *RetryInfo `json:"retry,omitempty"`
}

// Role is one managed service.
type Role interface {
	Name() string
	// Decode validates a raw spec and returns the typed spec with defaults.
	Decode(raw []byte) (any, error)
	// Converge brings the host to the spec. It must be idempotent.
	Converge(ctx context.Context, spec any, hash string, report Reporter) (Outcome, error)
	// Status renders the role's status body. spec may be nil (no desired state).
	Status(ctx context.Context, spec any, c Common) (any, error)
}

type entry struct {
	role        Role
	convergeMu  sync.Mutex
	wake        chan struct{}
	desiredRaw  []byte
	desiredHash string
	spec        any
	common      Common
	block       *RetryInfo // a held deterministic failure
	forceRetry  bool       // the operator asked for one attempt now
	prereq      Prereq
}

// Manager owns every role's desired state and status.
type Manager struct {
	dirs    config.Dirs
	mu      sync.Mutex
	entries map[string]*entry
	logger  *log.Logger
	now     func() time.Time
}

// NewManager registers roles.
func NewManager(dirs config.Dirs, logger *log.Logger, rs ...Role) *Manager {
	m := &Manager{dirs: dirs, entries: map[string]*entry{}, logger: logger, now: time.Now}
	for _, r := range rs {
		m.entries[r.Name()] = &entry{role: r, wake: make(chan struct{}, 1), common: Common{State: "absent"}}
	}
	return m
}

// Names lists registered roles in a stable order.
func (m *Manager) Names() []string {
	out := make([]string, 0, len(m.entries))
	for n := range m.entries {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Role returns a registered role.
func (m *Manager) Role(name string) (Role, bool) {
	e, ok := m.entries[name]
	if !ok {
		return nil, false
	}
	return e.role, true
}

// Load restores desired specs and last-known status from disk.
func (m *Manager) Load() error {
	for name, e := range m.entries {
		raw, err := os.ReadFile(filepath.Join(m.dirs.Desired(), name+".json"))
		if err == nil {
			spec, derr := e.role.Decode(raw)
			hash, herr := canon.Hash(raw)
			if derr == nil && herr == nil {
				e.desiredRaw, e.desiredHash, e.spec = raw, hash, spec
				e.common.DesiredHash = hash
				e.common.State = "installing"
			} else {
				m.logger.Printf("ignoring stored %s spec: %v %v", name, derr, herr)
			}
		}
		sraw, err := os.ReadFile(filepath.Join(m.dirs.Status(), name+".json"))
		if err == nil {
			var c Common
			if json.Unmarshal(sraw, &c) == nil {
				e.common.AppliedHash = c.AppliedHash
				e.common.Version = c.Version
				e.common.LastChange = c.LastChange
				// A held failure survives an agent restart, so restarting the agent cannot start a
				// restart loop of the service it manages.
				if c.Retry != nil && c.Retry.Blocked && c.Retry.WaitingFor == "" && c.Retry.DesiredHash == e.desiredHash && e.desiredHash != "" {
					r := *c.Retry
					e.block = &r
					e.common.Retry = &r
					e.common.State, e.common.Message = "error", c.Message
				}
			}
		}
	}
	return nil
}

// Put validates and stores a new desired spec and wakes the converger.
func (m *Manager) Put(name string, raw []byte) (string, error) {
	e, ok := m.entries[name]
	if !ok {
		return "", fmt.Errorf("unknown role %q", name)
	}
	spec, err := e.role.Decode(raw)
	if err != nil {
		return "", err
	}
	hash, err := canon.Hash(raw)
	if err != nil {
		return "", err
	}
	if err := config.WriteFileAtomic(filepath.Join(m.dirs.Desired(), name+".json"), raw, 0o600); err != nil {
		return "", err
	}
	m.mu.Lock()
	e.desiredRaw, e.desiredHash, e.spec = raw, hash, spec
	e.common.DesiredHash = hash
	if e.block != nil && e.block.DesiredHash == hash {
		// The same desired state again (the control plane re-sends it): the held failure stays visible
		// and nothing is woken.
		m.mu.Unlock()
		return hash, nil
	}
	if e.block != nil {
		e.common.Retry, e.block = nil, nil // a different desired state ends the hold
	}
	if e.common.AppliedHash != hash {
		e.common.State = "installing"
		e.common.Message = ""
	}
	m.mu.Unlock()
	select {
	case e.wake <- struct{}{}:
	default:
	}
	return hash, nil
}

// Spec returns the current typed spec, or nil.
func (m *Manager) Spec(name string) any {
	e, ok := m.entries[name]
	if !ok {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return e.spec
}

// Common returns the shared status of a role.
func (m *Manager) Common(name string) Common {
	e, ok := m.entries[name]
	if !ok {
		return Common{State: "absent"}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return e.common
}

// DesiredHash returns the hash of the stored spec, or nil when none exists.
func (m *Manager) DesiredHash(name string) *string {
	e, ok := m.entries[name]
	if !ok {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if e.desiredHash == "" {
		return nil
	}
	h := e.desiredHash
	return &h
}

// Status renders a role's full status body.
func (m *Manager) Status(ctx context.Context, name string) (any, error) {
	e, ok := m.entries[name]
	if !ok {
		return nil, fmt.Errorf("unknown role %q", name)
	}
	m.mu.Lock()
	spec, c := e.spec, e.common
	m.mu.Unlock()
	return e.role.Status(ctx, spec, c)
}

// TryLockConverge takes a role's converge lock without waiting, so an
// operation that must not overlap a converge (a reset) can refuse instead of
// queueing behind a long install. The returned function releases the lock.
func (m *Manager) TryLockConverge(name string) (func(), bool) {
	e, ok := m.entries[name]
	if !ok || !e.convergeMu.TryLock() {
		return nil, false
	}
	return e.convergeMu.Unlock, true
}

// ResetApplied forgets what a role has applied, so the next converge treats
// the host as fresh. Persisted, like every status change.
func (m *Manager) ResetApplied(name string) {
	e, ok := m.entries[name]
	if !ok {
		return
	}
	m.mu.Lock()
	e.common.AppliedHash, e.common.Version, e.common.Message = "", "", ""
	e.common.State = "installing"
	e.common.Retry, e.block = nil, nil
	c := e.common
	m.mu.Unlock()
	if raw, err := json.Marshal(c); err == nil {
		_ = config.WriteFileAtomic(filepath.Join(m.dirs.Status(), name+".json"), raw, 0o600)
	}
}

// Wake asks a role's converge loop to run now.
func (m *Manager) Wake(name string) {
	if e, ok := m.entries[name]; ok {
		select {
		case e.wake <- struct{}{}:
		default:
		}
	}
}

// Start launches one converge goroutine per role.
func (m *Manager) Start(ctx context.Context) {
	for name, e := range m.entries {
		go m.loop(ctx, name, e)
	}
}

// ConvergeNow runs one converge pass for a role synchronously (tests, CLI).
func (m *Manager) ConvergeNow(ctx context.Context, name string) {
	if e, ok := m.entries[name]; ok {
		m.converge(ctx, name, e)
	}
}

func (m *Manager) loop(ctx context.Context, name string, e *entry) {
	m.converge(ctx, name, e)
	ticker := time.NewTicker(ConvergeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-e.wake:
		case <-ticker.C:
		}
		m.converge(ctx, name, e)
	}
}

func (m *Manager) converge(ctx context.Context, name string, e *entry) {
	e.convergeMu.Lock()
	defer e.convergeMu.Unlock()

	m.mu.Lock()
	spec, hash := e.spec, e.desiredHash
	blk, forced, prereq := e.block, e.forceRetry, e.prereq
	e.forceRetry = false
	m.mu.Unlock()
	if spec == nil {
		return
	}
	// A role behind a failed prerequisite does nothing at all: no restart, no gateway recreated.
	if prereq != nil {
		if waiting, perr := prereq(spec); perr != nil {
			m.hold(name, e, hash, &RetryInfo{Blocked: true, Class: string(ClassPrerequisite), Reason: perr.Error(), WaitingFor: waiting}, perr, false)
			return
		}
		m.mu.Lock()
		if e.common.Retry != nil && e.common.Retry.WaitingFor != "" {
			e.common.Retry = nil // the prerequisite cleared: converge normally below
		}
		m.mu.Unlock()
	}
	// The fingerprint is only read while a failure is held, or just after one: it is the role's own
	// cheap look at the inputs, never part of a normal healthy tick.
	fingerprint := func() string {
		if f, ok := e.role.(Fingerprinter); ok {
			return f.Fingerprint(ctx, spec)
		}
		return ""
	}
	var fp string
	if blk != nil && !forced {
		fp = fingerprint()
		due := blk.NextAutoRetry != "" && !m.now().Before(parseTime(blk.NextAutoRetry))
		if blk.DesiredHash == hash && blk.Fingerprint == fp && !due {
			return // still the same failure on the same input: do not touch the service again
		}
		if blk.DesiredHash == hash && blk.Fingerprint != fp {
			m.logger.Printf("%s: the inputs of a held failure changed; trying again", name)
		}
	}
	report := func(state, message string) {
		m.mu.Lock()
		e.common.State, e.common.Message = state, message
		m.mu.Unlock()
	}
	out, err := e.role.Converge(ctx, spec, hash, report)
	if _, det := AsDeterministic(err); det {
		fp = fingerprint() // what the role saw when it failed, after its own restore
	}
	m.mu.Lock()
	// A newer spec may have been stored while this one was converging. The result
	// below is about the spec that was snapshotted, so it is recorded as exactly
	// that (the applied hash) and must not make the newer spec look finished: the
	// state and message stay those of the newer spec, and the loop runs again.
	superseded := e.desiredHash != hash
	if superseded {
		if err == nil {
			e.common.AppliedHash = hash
			e.common.Version = out.Version
		} else {
			m.logger.Printf("%s: converge of a superseded spec failed: %v", name, err)
		}
		c := e.common
		m.mu.Unlock()
		if raw, jerr := json.Marshal(c); jerr == nil {
			_ = config.WriteFileAtomic(filepath.Join(m.dirs.Status(), name+".json"), raw, 0o600)
		}
		select {
		case e.wake <- struct{}{}:
		default:
		}
		return
	}
	if err != nil {
		if d, ok := AsDeterministic(err); ok {
			now := m.now()
			info := &RetryInfo{Blocked: true, Class: string(d.Class), Scope: d.Scope, Reason: err.Error(),
				Since: now.UTC().Format(time.RFC3339), LastAttempt: now.UTC().Format(time.RFC3339), Attempts: 1,
				NextAutoRetry: now.Add(BlockedRecheck).UTC().Format(time.RFC3339), Fingerprint: fp, DesiredHash: hash}
			if blk != nil && blk.DesiredHash == hash {
				info.Since, info.Attempts, info.ManualRetries = blk.Since, blk.Attempts+1, blk.ManualRetries
				if forced {
					info.ManualRetries++
				}
			} else if forced {
				info.ManualRetries = 1
			}
			e.block, e.common.Retry = info, info
			m.logger.Printf("%s: converge failed (%s, held): %v; it will not run again until the desired state, the software or schema it reads, or the certificate changes, an explicit retry, or %s", name, d.Class, err, info.NextAutoRetry)
		} else {
			e.block, e.common.Retry = nil, nil
			m.logger.Printf("%s: converge failed: %v", name, err)
		}
		e.common.State = "error"
		e.common.Message = err.Error()
	} else {
		if e.common.AppliedHash != hash {
			e.common.LastChange = time.Now().UTC().Format(time.RFC3339)
		}
		e.common.AppliedHash = hash
		e.common.Version = out.Version
		e.common.Message = ""
		e.block, e.common.Retry = nil, nil
		if out.Enabled {
			e.common.State = "ready"
		} else {
			e.common.State = "stopped"
		}
	}
	c := e.common
	m.mu.Unlock()
	if raw, err := json.Marshal(c); err == nil {
		_ = config.WriteFileAtomic(filepath.Join(m.dirs.Status(), name+".json"), raw, 0o600)
	}
}

// hold records that a role is not converging because of something outside it.
func (m *Manager) hold(name string, e *entry, hash string, info *RetryInfo, cause error, _ bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cur := e.common.Retry; cur == nil || cur.Reason != info.Reason || cur.WaitingFor != info.WaitingFor {
		info.Since = m.now().UTC().Format(time.RFC3339)
		m.logger.Printf("%s: waiting, not converging: %v", name, cause)
	} else {
		info.Since = cur.Since
	}
	info.DesiredHash = hash
	e.common.Retry = info
	e.common.State, e.common.Message = "error", cause.Error()
}

func parseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// Retry asks a role to run one attempt now, whatever it is holding. It returns false for an
// unknown role.
func (m *Manager) Retry(name string) bool {
	e, ok := m.entries[name]
	if !ok {
		return false
	}
	m.mu.Lock()
	e.forceRetry = true
	m.mu.Unlock()
	select {
	case e.wake <- struct{}{}:
	default:
	}
	return true
}

// Held returns a copy of the failure a role is holding, or nil.
func (m *Manager) Held(name string) *RetryInfo {
	e, ok := m.entries[name]
	if !ok {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if e.common.Retry == nil {
		return nil
	}
	r := *e.common.Retry
	return &r
}

// SetPrereq makes a role wait while f reports an error. f must be cheap and side-effect free.
func (m *Manager) SetPrereq(name string, f Prereq) {
	if e, ok := m.entries[name]; ok {
		m.mu.Lock()
		e.prereq = f
		m.mu.Unlock()
	}
}
