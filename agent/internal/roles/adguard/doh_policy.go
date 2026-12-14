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

// finishDoHPolicy is the last step of a converge: it applies the DoH policy when the spec
// asks for it and otherwise changes nothing.
func (r *Role) finishDoHPolicy(ctx context.Context, s *Spec, yamlPath, version string, report roles.Reporter, stop, start func(context.Context) error) (roles.Outcome, error) {
	if s.DoHBackend {
		wait := func(ctx context.Context) error { return r.waitWeb(ctx, s.LocalBase()) }
		if err := r.ensureDoHPolicy(ctx, yamlPath, report, stop, start, wait); err != nil {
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

// ensureDoHPolicy makes AdGuardHome.yaml match the DoH gateway's needs. It edits only the
// policy keys, keeps a copy of the file, stops AdGuard Home around the edit, verifies the
// result after the restart, and restores the copy when anything fails.
func (r *Role) ensureDoHPolicy(ctx context.Context, yamlPath string, report roles.Reporter, stop, start func(context.Context) error, wait func(context.Context) error) error {
	raw, err := os.ReadFile(yamlPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", yamlPath, err)
	}
	cur, err := aghyaml.ReadDoHPolicy(raw)
	if err != nil {
		return fmt.Errorf("read %s: %w", yamlPath, err)
	}
	if err := checkAdminAddress(cur.HTTPAddress); err != nil {
		return err
	}
	if cur.PortHTTPS != 0 {
		return aghyaml.ErrPortHTTPS
	}
	if len(cur.Problems()) == 0 {
		return nil
	}
	next, changed, err := aghyaml.ApplyDoHBackendPolicy(raw)
	if err != nil {
		return err
	}
	if !changed {
		return nil
	}
	report("configuring", "preparing AdGuard Home for the DoH gateway")
	backup := yamlPath + ".pre-doh-policy"
	if err := config.WriteFileAtomic(backup, raw, 0o600); err != nil {
		return err
	}
	mode := os.FileMode(0o600)
	if fi, err := os.Stat(yamlPath); err == nil {
		mode = fi.Mode().Perm()
	}
	restore := func(cause error) error {
		_ = stop(ctx)
		werr := config.WriteFileAtomic(yamlPath, raw, mode)
		serr := start(ctx)
		if err := errors.Join(werr, serr); err != nil {
			return fmt.Errorf("%w (and restoring the previous AdGuardHome.yaml: %v)", cause, err)
		}
		_ = wait(ctx)
		return fmt.Errorf("%w; the previous AdGuardHome.yaml was restored", cause)
	}
	if err := stop(ctx); err != nil {
		return err
	}
	if err := config.WriteFileAtomic(yamlPath, next, mode); err != nil {
		_ = start(ctx)
		return err
	}
	if err := start(ctx); err != nil {
		return restore(err)
	}
	if err := wait(ctx); err != nil {
		return restore(err)
	}
	after, err := os.ReadFile(yamlPath)
	if err != nil {
		return restore(err)
	}
	p, err := aghyaml.ReadDoHPolicy(after)
	if err != nil || len(p.Problems()) != 0 {
		return restore(fmt.Errorf("AdGuardHome.yaml does not carry the DoH policy after the restart (AdGuard Home rewrote it): %v", p.Problems()))
	}
	return nil
}
