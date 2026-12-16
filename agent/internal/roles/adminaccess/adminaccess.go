// Package adminaccess is the role around internal/adminaccess: it validates the desired spec, applies it to the
// agent's in-process listener set, and reports the real state of every listener (R6.2.4).
//
// The desired spec is persisted by the roles manager and converged again every 30 seconds and at start, so the
// settings survive an agent restart, an AdGuard Home restart, a Keepalived restart and a host reboot without
// anything else holding them. Applying is transactional (see adminaccess.Server.Apply), and nothing here
// touches DNS, certificates, the DoH gateway or IPVS: a management failure cannot remove a DNS service.
package adminaccess

import (
	"context"
	"fmt"

	"adguard-admin/agent/internal/adminaccess"
	"adguard-admin/agent/internal/certstore"
	"adguard-admin/agent/internal/mgmtcert"
	"adguard-admin/agent/internal/roles"
)

// Scope names this role's failures.
const Scope = "admin_access"

// Role implements roles.Role.
type Role struct {
	Server   *adminaccess.Server
	StoreDir string // the certificate store whose live generation https listeners use
	// AgentPort is the agent's own API port; it is reserved.
	AgentPort int
}

// New builds the role around a production listener set.
func New(srv *adminaccess.Server, storeDir string, agentPort int) *Role {
	return &Role{Server: srv, StoreDir: storeDir, AgentPort: agentPort}
}

func (r *Role) Name() string { return "admin_access" }

// Decode validates a spec. It never touches the host.
func (r *Role) Decode(raw []byte) (any, error) {
	s, err := adminaccess.ParseSpec(raw)
	if err != nil {
		return nil, err
	}
	if s.Enabled && r.StoreDir != "" {
		// https always uses the agent's validated live generation, never a path the caller names.
		if s.CertFile != "" || s.KeyFile != "" {
			return nil, fmt.Errorf("cert_file and key_file are set by the agent, not by the specification")
		}
		s.CertFile, s.KeyFile = r.StoreDir+"/live/"+certstore.CertFile, r.StoreDir+"/live/"+certstore.KeyFile
	}
	var extra []int
	if r.AgentPort > 0 {
		extra = append(extra, r.AgentPort)
	}
	if err := s.Validate(extra...); err != nil {
		return nil, err
	}
	return s, nil
}

// Converge makes the listeners equal the spec. A bind failure is transient (a port a service holds for a
// moment) and is tried again every 30 seconds; the previous listeners keep running meanwhile.
func (r *Role) Converge(_ context.Context, spec any, _ string, report roles.Reporter) (roles.Outcome, error) {
	s := spec.(*adminaccess.Spec)
	if report != nil {
		report("applying", "applying the management listeners")
	}
	if err := r.Server.Apply(s); err != nil {
		return roles.Outcome{}, err
	}
	return roles.Outcome{Enabled: s.Enabled}, nil
}

type statusBody struct {
	Available bool                         `json:"available"`
	Enabled   bool                         `json:"enabled"`
	Listeners []adminaccess.ListenerStatus `json:"listeners"`
	// Identities are the management certificates this host holds (names, expiry, fingerprints; never keys or paths).
	Identities []mgmtcert.Info  `json:"identities,omitempty"`
	Message    string           `json:"message,omitempty"`
	Retry      *roles.RetryInfo `json:"retry,omitempty"`
}

// Status reports what is really listening, not what was asked for.
func (r *Role) Status(ctx context.Context, spec any, c roles.Common) (any, error) {
	b := statusBody{Available: true, Retry: c.Retry}
	if s, ok := spec.(*adminaccess.Spec); ok && s != nil {
		b.Enabled = s.Enabled
	}
	if r.Server.Certs != nil {
		for _, p := range mgmtcert.Purposes {
			if in := r.Server.Certs.Info(p); in.State != "none" {
				b.Identities = append(b.Identities, in)
			}
		}
	}
	b.Listeners = r.Server.Status(ctx)
	if b.Listeners == nil {
		b.Listeners = []adminaccess.ListenerStatus{}
	}
	if c.State == "error" {
		b.Message = c.Message
	}
	return b, nil
}
