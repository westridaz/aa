// Package activation is the role through which the control plane delivers the
// operator's per-protocol authorizations (R6.3). The role changes no service by
// itself: it only records which protocols the operator authorized, so the other
// roles' gates can consult them.
package activation

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"time"

	act "adguard-admin/agent/internal/activation"
	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/roles"
)

// Spec is the desired authorization set. An empty list revokes everything.
type Spec struct {
	Grants []act.Grant `json:"grants"`
}

// IsEnabled lets the manager report the role as on only while a grant exists.
func (s *Spec) IsEnabled() bool { return s != nil && len(s.Grants) > 0 }

// Role implements roles.Role.
type Role struct {
	Store  *act.Store
	Logger *log.Logger
}

// New builds the role and installs its store as the process-wide one.
func New(d config.Dirs, logger *log.Logger) *Role {
	if logger == nil {
		logger = log.New(os.Stderr, "activation: ", log.LstdFlags)
	}
	st := &act.Store{Path: act.PathIn(d)}
	if err := st.Initialize(); err != nil { // a fresh host gets a valid empty record; an existing file (even a corrupt one) is never replaced
		logger.Printf("cannot initialize the authorization store: %v", err)
	}
	if err := st.Load(); err != nil {
		logger.Printf("%v: every encrypted protocol stays off", err)
	}
	act.Install(st)
	return &Role{Store: st, Logger: logger}
}

func (r *Role) Name() string { return "activation" }

// Decode validates without touching the host.
func (r *Role) Decode(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	s := &Spec{}
	if err := dec.Decode(s); err != nil {
		return nil, fmt.Errorf("invalid activation spec: %w", err)
	}
	t := r.Store.Now
	now := func() time.Time {
		if t != nil {
			return t()
		}
		return time.Now()
	}()
	seen := map[string]bool{}
	for _, g := range s.Grants {
		if err := g.Validate(now); err != nil {
			return nil, err
		}
		if seen[g.Kind] {
			return nil, fmt.Errorf("%s is granted twice", g.Kind)
		}
		seen[g.Kind] = true
	}
	return s, nil
}

// Converge records the grants. Removing one is immediate: the protocol's gate
// closes, and the configuration already applied is not edited by this role (the
// other roles and the director's own gate report the consequence).
func (r *Role) Converge(_ context.Context, spec any, _ string, report roles.Reporter) (roles.Outcome, error) {
	s := spec.(*Spec)
	report("configuring", "recording protocol authorizations")
	if err := r.Store.Replace(append([]act.Grant(nil), s.Grants...)); err != nil {
		return roles.Outcome{}, err
	}
	return roles.Outcome{Enabled: len(s.Grants) > 0, Version: fmt.Sprintf("%d", len(s.Grants))}, nil
}

// Status shows what is in force; grants carry no secret.
func (r *Role) Status(_ context.Context, _ any, c roles.Common) (any, error) {
	return map[string]any{
		"state": c.State, "desired_hash": c.DesiredHash, "applied_hash": c.AppliedHash,
		"version": c.Version, "message": c.Message, "last_change": c.LastChange,
		"grants": act.Grants(),
	}, nil
}
