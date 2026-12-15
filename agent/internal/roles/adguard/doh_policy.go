package adguard

// Preparing AdGuard Home for the restricted DoH gateway (R3.1). Locked: Decode refuses
// doh_backend while DoHBackendAvailable is false, so a production agent never reaches this.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"

	"adguard-admin/agent/internal/aghyaml"
	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/roles"
)

// Scopes of a held failure.
const (
	ScopeDoHPolicy          = "doh_policy"
	ScopeEncryptedListeners = "encrypted_listeners"
)

// finishDoHPolicy is the last step of a converge: it applies the DoH backend policy and the
// encrypted listener settings when the spec asks for them (both are locked in production) and
// otherwise changes nothing.
func (r *Role) finishDoHPolicy(ctx context.Context, s *Spec, yamlPath, version string, report roles.Reporter, stop, start func(context.Context) error) (roles.Outcome, error) {
	wait := func(ctx context.Context) error { return r.waitWeb(ctx, s.LocalBase()) }
	if s.DoHBackend {
		if err := r.ensureDoHPolicy(ctx, yamlPath, report, stop, start, wait); err != nil {
			return roles.Outcome{}, err
		}
	}
	if s.TLS != nil {
		if err := r.ensureEncryptedListeners(ctx, yamlPath, s.TLS, report, stop, start, wait); err != nil {
			return roles.Outcome{}, err
		}
	}
	return roles.Outcome{Version: version, Enabled: true}, nil
}

// checkAdminAddress refuses an administration interface that a client-facing address could
// reach: it must listen on a loopback address.
func checkAdminAddress(hostport string) error {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return fmt.Errorf("http.address %q is not host:port", hostport)
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil || !ip.IsLoopback() {
		return fmt.Errorf("the admin interface listens on %q: with the DoH gateway it must listen on a loopback address, or a client-facing address could reach it", hostport)
	}
	return nil
}

// yamlEdit is one policy edit of AdGuardHome.yaml.
type yamlEdit struct {
	message  string
	precheck func(raw []byte) error                 // refuse, before anything changes
	apply    func(raw []byte) ([]byte, bool, error) // the minimal edit; changed=false means nothing to do
	verify   func(raw []byte) error                 // the file after the restart must still carry it
	scope    string                                 // what a failure of this edit blocks: "doh_policy" or "encrypted_listeners"
}

// precheckClass classifies a refusal made before anything changed. All of them are deterministic: the
// same file gives the same answer.
func precheckClass(err error) roles.FailureClass {
	var se *aghyaml.SchemaError
	switch {
	case errors.As(err, &se):
		return roles.ClassSchema
	case errors.Is(err, aghyaml.ErrPortHTTPS), strings.Contains(err.Error(), "loopback"):
		return roles.ClassPolicy
	default:
		return roles.ClassSchema // unreadable or malformed configuration
	}
}

// ensureYAMLPolicy makes AdGuardHome.yaml match an edit. It edits only the policy keys, keeps a
// copy of the file, stops AdGuard Home around the edit, verifies the result after the restart, and
// restores the copy when anything fails.
func (r *Role) ensureYAMLPolicy(ctx context.Context, yamlPath string, report roles.Reporter, stop, start func(context.Context) error, wait func(context.Context) error, e yamlEdit) error {
	raw, err := os.ReadFile(yamlPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", yamlPath, err)
	}
	if err := e.precheck(raw); err != nil {
		return roles.Deterministic(precheckClass(err), e.scope, err)
	}
	next, changed, err := e.apply(raw)
	if err != nil {
		return roles.Deterministic(precheckClass(err), e.scope, err)
	}
	if !changed {
		return nil
	}
	report("configuring", e.message)
	backup := yamlPath + ".pre-doh-policy"
	if err := config.WriteFileAtomic(backup, raw, 0o600); err != nil {
		return err
	}
	mode := os.FileMode(0o600)
	if fi, err := os.Stat(yamlPath); err == nil {
		mode = fi.Mode().Perm()
	}
	// restore puts the previous file back and restarts. When that worked, the failure is one that trying
	// the same edit again cannot fix (the server would rewrite or reject the file the same way), so it is
	// returned as deterministic and the converge loop holds it instead of restarting AdGuard Home every
	// 30 seconds. When restoring itself failed the host is in an unknown state and the error stays an
	// ordinary, retried one.
	restore := func(cause error, class roles.FailureClass) error {
		_ = stop(ctx)
		werr := config.WriteFileAtomic(yamlPath, raw, mode)
		serr := start(ctx)
		if err := errors.Join(werr, serr); err != nil {
			return fmt.Errorf("%w (and restoring the previous AdGuardHome.yaml: %v)", cause, err)
		}
		_ = wait(ctx)
		return roles.Deterministic(class, e.scope, fmt.Errorf("%w; the previous AdGuardHome.yaml was restored and AdGuard Home was left running on it; the agent will not restart it again for this until the configuration, the AdGuard Home version or the certificate changes, or you retry", cause))
	}
	if err := stop(ctx); err != nil {
		return err
	}
	if err := config.WriteFileAtomic(yamlPath, next, mode); err != nil {
		_ = start(ctx)
		return err
	}
	if err := start(ctx); err != nil {
		return restore(err, roles.ClassRejected)
	}
	if err := wait(ctx); err != nil {
		return restore(err, roles.ClassRejected)
	}
	after, err := os.ReadFile(yamlPath)
	if err != nil {
		return restore(err, roles.ClassRejected)
	}
	if err := e.verify(after); err != nil {
		return restore(err, roles.ClassRewritten)
	}
	return nil
}

// ensureDoHPolicy makes AdGuardHome.yaml match the DoH gateway's needs.
func (r *Role) ensureDoHPolicy(ctx context.Context, yamlPath string, report roles.Reporter, stop, start func(context.Context) error, wait func(context.Context) error) error {
	return r.ensureYAMLPolicy(ctx, yamlPath, report, stop, start, wait, yamlEdit{
		message: "preparing AdGuard Home for the DoH gateway",
		scope:   ScopeDoHPolicy,
		precheck: func(raw []byte) error {
			cur, err := aghyaml.ReadDoHPolicy(raw)
			if err != nil {
				return err
			}
			if err := checkAdminAddress(cur.HTTPAddress); err != nil {
				return err
			}
			if cur.PortHTTPS != 0 {
				return aghyaml.ErrPortHTTPS
			}
			return cur.SchemaError()
		},
		apply: aghyaml.ApplyDoHBackendPolicy,
		verify: func(after []byte) error {
			p, err := aghyaml.ReadDoHPolicy(after)
			if err != nil || len(p.Problems()) != 0 {
				return fmt.Errorf("AdGuardHome.yaml does not carry the DoH policy after the restart (AdGuard Home rewrote it; schema_version %d, setting %s): %v", p.SchemaVersion, p.Setting, p.Problems())
			}
			return nil
		},
	})
}

// ensureEncryptedListeners points AdGuard Home's DoT and DoQ at the agent's certificate store.
// AdGuard Home reloads those files when they change, so later renewals need no call from here.
func (r *Role) ensureEncryptedListeners(ctx context.Context, yamlPath string, t *TLSListeners, report roles.Reporter, stop, start func(context.Context) error, wait func(context.Context) error) error {
	want := t.settings()
	return r.ensureYAMLPolicy(ctx, yamlPath, report, stop, start, wait, yamlEdit{
		message: "configuring AdGuard Home's encrypted listeners",
		scope:   ScopeEncryptedListeners,
		precheck: func(raw []byte) error {
			pol, err := aghyaml.ReadDoHPolicy(raw)
			if err != nil {
				return err
			}
			// DoT and DoQ are served on the DNS addresses; the admin interface must stay on loopback.
			return checkAdminAddress(pol.HTTPAddress)
		},
		apply: func(raw []byte) ([]byte, bool, error) { return aghyaml.ApplyEncryptedListeners(raw, want) },
		verify: func(after []byte) error {
			st, err := aghyaml.ReadEncrypted(after)
			if err != nil || len(st.Problems(want)) != 0 {
				return fmt.Errorf("AdGuardHome.yaml does not carry the encrypted listener settings after the restart: %v", st.Problems(want))
			}
			return nil
		},
	})
}
