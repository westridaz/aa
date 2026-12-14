// Package activation holds the operator's authorization to run an encrypted
// DNS protocol on this host (R6.3).
//
// Three different things decide whether DoT, DoH or DoQ runs, and they are kept
// apart on purpose:
//
//   - artifact capability: this binary contains the code (see capabilities.Artifact);
//   - operator authorization: a grant held here, sent by the control plane after an
//     explicit operator action, naming the protocol, a scope and an expiry;
//   - runtime readiness: certificates valid, listeners up, exposure guard clean,
//     verified by the roles and the manager at run time.
//
// Having the first never implies the second. With no grant file, or an empty or
// expired one, every protocol is off. A grant is per protocol (DoT, DoH and DoQ
// are independent), carries a mandatory expiry, and a "test" scope grant is
// short-lived (at most 30 days) so a TEST authorization cannot silently become a
// standing production one. Nothing here is a global switch.
package activation

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"adguard-admin/agent/internal/config"
)

// Kinds are the protocols that can be authorized. Plain DNS needs no grant.
var Kinds = []string{"dot", "doh", "doq"}

const (
	ScopeTest    = "test"
	ScopeRelease = "release"
	MaxTest      = 30 * 24 * time.Hour
	MaxRelease   = 365 * 24 * time.Hour
)

// Grant is one protocol's authorization.
type Grant struct {
	Kind    string    `json:"kind"`
	Scope   string    `json:"scope"`
	ID      string    `json:"id"`                // the operator's authorization reference
	Expires time.Time `json:"expires"`           // mandatory
	By      string    `json:"by,omitempty"`      // who authorized (informational)
	Granted time.Time `json:"granted,omitempty"` // when the manager issued it
}

// Validate checks one grant against now.
func (g Grant) Validate(now time.Time) error {
	ok := false
	for _, k := range Kinds {
		ok = ok || k == g.Kind
	}
	if !ok {
		return fmt.Errorf("unknown protocol %q (dot, doh or doq)", g.Kind)
	}
	var max time.Duration
	switch g.Scope {
	case ScopeTest:
		max = MaxTest
	case ScopeRelease:
		max = MaxRelease
	default:
		return fmt.Errorf("%s: scope must be %q or %q", g.Kind, ScopeTest, ScopeRelease)
	}
	if g.ID == "" || len(g.ID) > 64 {
		return fmt.Errorf("%s: an authorization id of 1 to 64 characters is required", g.Kind)
	}
	if g.Expires.IsZero() {
		return fmt.Errorf("%s: an expiry is required", g.Kind)
	}
	if !g.Expires.After(now) {
		return fmt.Errorf("%s: the authorization has already expired", g.Kind)
	}
	if g.Expires.After(now.Add(max)) {
		return fmt.Errorf("%s: a %s authorization may last at most %d days", g.Kind, g.Scope, int(max/(24*time.Hour)))
	}
	return nil
}

// Store is the persisted set of grants.
type Store struct {
	Path string
	Now  func() time.Time

	mu     sync.Mutex
	grants map[string]Grant
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Path returns the file location under the agent's state directory.
func PathIn(d config.Dirs) string { return filepath.Join(d.State, "activation.json") }

// Load reads the file. A missing file is an empty set; a corrupt one is an error
// and leaves the set empty (fail closed).
func (s *Store) Load() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.grants = map[string]Grant{}
	raw, err := os.ReadFile(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var list []Grant
	if err := json.Unmarshal(raw, &list); err != nil {
		return fmt.Errorf("activation file is corrupt: %w", err)
	}
	for _, g := range list {
		s.grants[g.Kind] = g
	}
	return nil
}

// Replace sets the whole grant set (declarative) and persists it 0600 before it
// takes effect. Every grant is validated; one bad grant rejects the whole set.
func (s *Store) Replace(list []Grant) error {
	now := s.now()
	seen := map[string]bool{}
	for _, g := range list {
		if err := g.Validate(now); err != nil {
			return err
		}
		if seen[g.Kind] {
			return fmt.Errorf("%s is granted twice", g.Kind)
		}
		seen[g.Kind] = true
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Kind < list[j].Kind })
	raw, _ := json.MarshalIndent(list, "", "  ")
	if err := config.WriteFileAtomic(s.Path, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.grants = map[string]Grant{}
	for _, g := range list {
		s.grants[g.Kind] = g
	}
	return nil
}

// Authorized reports whether the protocol is currently authorized.
func (s *Store) Authorized(kind string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.grants[kind]
	return ok && g.Expires.After(s.now())
}

// Snapshot lists the grants that are in force now, sorted by protocol. It
// carries no secret.
func (s *Store) Snapshot() []Grant {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Grant
	for _, g := range s.grants {
		if g.Expires.After(s.now()) {
			out = append(out, g)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out
}

var current atomic.Pointer[Store]

// Install makes s the process-wide store. Until it is called every protocol is off.
func Install(s *Store) { current.Store(s) }

// Authorized reports whether the process-wide store authorizes the protocol.
func Authorized(kind string) bool {
	s := current.Load()
	return s != nil && s.Authorized(kind)
}

// Any reports whether any protocol is authorized.
func Any() bool {
	for _, k := range Kinds {
		if Authorized(k) {
			return true
		}
	}
	return false
}

// Grants lists the process-wide grants in force.
func Grants() []Grant {
	if s := current.Load(); s != nil {
		return s.Snapshot()
	}
	return nil
}
