package unbound

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"

	"adguard-admin/agent/internal/roles"
)

// DNSRecheck is how often the network-dependent checks (resolution and DNSSEC) run again once installed; the cheap local checks run on
// every convergence (30 s).
var DNSRecheck = 15 * time.Minute

// Role implements roles.Role.
type Role struct {
	Env      Env
	StateDir string

	// Guard lets the agent keep this background pass away from a configuration change that is in flight (R6.3 C4): it returns a release
	// function and true when the host is free. When it says false the pass is skipped, never reported as an error, and nothing is read or saved.
	Guard func() (func(), bool)

	mu       sync.Mutex
	last     *Report
	lastAt   time.Time
	notReady string
}

// New builds the role. stateDir is the agent's state directory for it.
func New(env Env, stateDir string) *Role { return &Role{Env: env, StateDir: stateDir} }

func (r *Role) Name() string { return "unbound" }

// Decode validates a spec against this host's memory and CPU count.
func (r *Role) Decode(raw []byte) (any, error) {
	mem := 0
	if b, err := r.Env.read("/proc/meminfo"); err == nil {
		mem = meminfoMiB(b)
	}
	return decode(raw, mem, runtime.NumCPU())
}

func (r *Role) remember(rep Report) {
	r.mu.Lock()
	r.last, r.lastAt = &rep, time.Now()
	r.mu.Unlock()
}

// Converge installs on a fresh host, or verifies what it installed. It never changes an installation that is ready.
func (r *Role) Converge(ctx context.Context, spec any, _ string, report roles.Reporter) (roles.Outcome, error) {
	s := spec.(*Spec)
	if r.Guard != nil {
		release, free := r.Guard()
		if !free {
			r.mu.Lock()
			var ver string
			if r.last != nil {
				ver = r.last.Version
			}
			r.mu.Unlock()
			return roles.Outcome{Version: ver, Enabled: true}, nil
		}
		defer release()
	}
	rec, err := LoadRecord(r.StateDir)
	if err != nil {
		return roles.Outcome{}, err
	}
	installed := rec != nil && rec.Phase != PhaseRolledBack
	if !s.Enabled {
		if installed {
			return roles.Outcome{}, roles.Deterministic(roles.ClassPolicy, "unbound_install",
				errors.New("turning the managed Unbound off in the desired state does not remove it; end the installation with an explicit lifecycle action (release, remove configuration or uninstall, R6.3 C7)"))
		}
		return roles.Outcome{Enabled: false}, nil
	}
	if rec != nil && rec.Phase == PhaseReady {
		if rec.PlanHash != PlanHash(s.Settings, s.Verify) {
			return roles.Outcome{}, roles.Deterministic(roles.ClassPolicy, "unbound_install",
				errors.New("the settings of an installed Unbound cannot be changed in this release; the installation is unchanged"))
		}
		return r.steady(ctx, s, rec)
	}
	inst := &Installer{Env: r.Env, StateDir: r.StateDir, Report: report}
	rec, err = inst.Install(ctx, s)
	var nv *NotVerified
	if errors.As(err, &nv) {
		r.remember(nv.Report)
		return roles.Outcome{}, fmt.Errorf("Unbound is installed and running on loopback but not verified yet: %s", nv.Why)
	}
	if err != nil {
		return roles.Outcome{}, err
	}
	rep := r.Env.Verify(ctx, s, rec, true)
	r.remember(rep)
	return roles.Outcome{Version: rep.Version, Enabled: true}, nil
}

// steady is the idle check of a ready installation: local facts every time, the network checks now and then, and a note when the host
// has been rebooted and the installation came back by itself.
func (r *Role) steady(ctx context.Context, s *Spec, rec *Record) (roles.Outcome, error) {
	dns := r.Env.now().Sub(parseT(rec.LastDNSCheck)) >= DNSRecheck
	rep := r.Env.Verify(ctx, s, rec, dns)
	if !dns {
		r.mu.Lock()
		if r.last != nil { // keep the last network results visible, labelled with their time
			for i, c := range rep.Checks {
				if c.Status == NotChecked && (c.ID == "resolution" || c.ID == "dnssec_valid" || c.ID == "dnssec_bogus") {
					if old, ok := r.last.Get(c.ID); ok {
						rep.Checks[i] = old
					}
				}
			}
		}
		r.mu.Unlock()
	} else {
		rec.LastDNSCheck = rep.CheckedAt
	}
	r.remember(rep)
	if id := bootID(r.Env); id != "" && id != rec.BootID && rep.Ready && !hasBoot(rec, id) {
		rec.RebootVerified = append(rec.RebootVerified, BootProof{BootID: id, At: rep.CheckedAt})
		rec.BootID = id
	}
	if dns || len(rec.RebootVerified) > 0 {
		_ = rec.Save(r.StateDir)
	}
	if !rep.Ready {
		var why string
		for _, c := range rep.Checks {
			if c.Status == Failed && !c.Advisory {
				why += c.ID + ": " + c.Detail + "; "
			}
		}
		return roles.Outcome{}, fmt.Errorf("the installed Unbound is not healthy (nothing is changed automatically): %s", why)
	}
	return roles.Outcome{Version: rep.Version, Enabled: true}, nil
}

func parseT(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return t
}

func hasBoot(rec *Record, id string) bool {
	for _, b := range rec.RebootVerified {
		if b.BootID == id {
			return true
		}
	}
	return false
}

// Status renders what the agent knows. It reads the record and the last report; it re-checks the cheap local facts only.
func (r *Role) Status(ctx context.Context, spec any, c roles.Common) (any, error) {
	out := map[string]any{
		"state": c.State, "desired_hash": c.DesiredHash, "applied_hash": c.AppliedHash, "version": c.Version,
		"message": c.Message, "last_change": c.LastChange,
	}
	var f Facts
	if b, err := r.Env.read("/etc/os-release"); err == nil {
		id, ver, pretty := parseOSRelease(b)
		f.Platform, f.PrettyName = Platform{ID: id, Version: ver, Arch: r.Env.arch()}, pretty
	}
	sup, _ := SupportFor(f.Platform)
	out["platform"] = map[string]any{"id": f.Platform.ID, "version": f.Platform.Version, "arch": f.Platform.Arch, "pretty": f.PrettyName,
		"managed_install_supported": sup.Managed, "tier": string(sup.Tier), "evidence": sup.Evidence}
	host := map[string]any{"cpus": runtime.NumCPU()}
	if b, err := r.Env.read("/proc/meminfo"); err == nil {
		host["mem_total_mib"] = meminfoMiB(b)
	}
	out["host"] = host
	rec, err := LoadRecord(r.StateDir)
	if err != nil {
		out["record_error"] = err.Error()
	}
	if rec != nil {
		out["install"] = map[string]any{
			"phase": rec.Phase, "plan_hash": rec.PlanHash, "started_at": rec.StartedAt, "ready_at": rec.ReadyAt,
			"packages_installed": rec.Installed, "packages_preexisting": rec.Preexisting, "ipv6": rec.IPv6,
			"settings": rec.Settings, "fragment_sha256": rec.FragmentSHA, "failure": rec.Failure,
			"resolvconf_unit_disabled": rec.ResolvconfUnitDisabled, "reboot_verified": rec.RebootVerified, "boot_id": rec.BootID,
		}
	}
	r.mu.Lock()
	if r.last != nil {
		out["report"] = r.last
	}
	r.mu.Unlock()
	return out, nil
}
