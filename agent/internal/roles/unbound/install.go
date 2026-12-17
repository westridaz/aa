package unbound

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/roles"
)

// Phases of an installation, persisted before each step so an interrupted one can be resumed or rolled back.
const (
	PhasePlanned        = "planned"
	PhaseDownloaded     = "downloaded"
	PhaseUnpacked       = "unpacked"
	PhaseDeps           = "deps_configured"
	PhaseStarted        = "started"
	PhaseReady          = "ready"
	PhaseRolledBack     = "rolled_back"
	PhaseRollbackFailed = "rollback_failed"
)

// Record is what the agent knows about its own installation. It exists only for an installation this agent started.
type Record struct {
	Version                int            `json:"version"`
	PlanHash               string         `json:"plan_hash"`
	Phase                  string         `json:"phase"`
	Platform               Platform       `json:"platform"`
	Closure                []PkgVersion   `json:"closure"`
	Installed              []string       `json:"installed"`   // packages this installation added (the only ones it may remove)
	Preexisting            []string       `json:"preexisting"` // required packages that were already there and are left alone
	IPv6                   bool           `json:"ipv6"`
	FragmentSHA            string         `json:"fragment_sha256"`
	ResolvBefore           ResolvSnapshot `json:"resolver_before"`
	OtherListeners         []string       `json:"other_listeners"`
	BootID                 string         `json:"boot_id"`
	StartedAt              string         `json:"started_at"`
	ReadyAt                string         `json:"ready_at,omitempty"`
	ResolvconfUnitDisabled bool           `json:"resolvconf_unit_disabled,omitempty"`
	RebootVerified         []BootProof    `json:"reboot_verified,omitempty"`
	Failure                string         `json:"failure,omitempty"`
	Settings               Settings       `json:"settings"`
	LastDNSCheck           string         `json:"last_dns_check,omitempty"`
}

// BootProof says the installation was seen working under a different boot than the one that installed it.
type BootProof struct {
	BootID string `json:"boot_id"`
	At     string `json:"at"`
}

// PkgVersion is one package of the dependency closure.
type PkgVersion struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

func (e Env) recordPath(stateDir string) string { return filepath.Join(stateDir, "install.json") }

// LoadRecord reads the installation record; nil when there is none.
func LoadRecord(stateDir string) (*Record, error) {
	b, err := os.ReadFile(filepath.Join(stateDir, "install.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r Record
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("the installation record is unreadable: %w", err)
	}
	return &r, nil
}

// Save writes the record atomically.
func (r *Record) Save(stateDir string) error {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(r, "", "  ")
	return config.WriteFileAtomic(filepath.Join(stateDir, "install.json"), b, 0o600)
}

var instRe = regexp.MustCompile(`^(Inst|Remv|Conf) (\S+)( \[([^\]]+)\])? ?(\(([^ )]+))?`)

// Closure parses `apt-get -s install` into the packages that would be newly installed. It returns an error when the plan would upgrade
// or remove anything, because the installation never changes unrelated packages.
func Closure(sim string) ([]PkgVersion, error) {
	var res []PkgVersion
	for _, l := range strings.Split(sim, "\n") {
		m := instRe.FindStringSubmatch(strings.TrimSpace(l))
		if m == nil {
			continue
		}
		switch m[1] {
		case "Remv":
			return nil, fmt.Errorf("the installation would remove %s", m[2])
		case "Inst":
			if m[4] != "" {
				return nil, fmt.Errorf("the installation would upgrade %s from %s; update the host first, this installation does not upgrade other packages", m[2], m[4])
			}
			res = append(res, PkgVersion{Name: m[2], Version: m[6]})
		}
	}
	if len(res) == 0 {
		return nil, errors.New("apt would install nothing")
	}
	return res, nil
}

func debGlob(name, version string) string {
	return name + "_" + strings.ReplaceAll(version, ":", "%3a") + "_*.deb"
}

// Installer performs one installation.
type Installer struct {
	Env      Env
	StateDir string
	Report   roles.Reporter
}

func (in *Installer) say(state, msg string) {
	if in.Report != nil {
		in.Report(state, msg)
	}
}

func (in *Installer) run(ctx context.Context, name string, args ...string) (string, error) {
	out, errb, err := in.Env.Run.Run(ctx, name, args...)
	if err != nil {
		return string(out), fmt.Errorf("%s: %v %s", name, err, firstLine(strings.TrimSpace(string(errb))))
	}
	return string(out), nil
}

// waitActive polls the unit for up to 20 seconds.
func (in *Installer) waitActive(ctx context.Context) bool {
	for i := 0; i < 20; i++ {
		out, _, _ := in.Env.Run.Run(ctx, "systemctl", "is-active", "unbound")
		if strings.TrimSpace(string(out)) == "active" {
			return true
		}
		in.Env.sleep(time.Second)
	}
	return false
}

func bootID(e Env) string {
	b, _ := e.read("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(b))
}

// Install runs the pipeline for a fresh host or resumes an interrupted one. It returns the record on success. A failure that left the
// host changed is rolled back before it is returned; a failure that changed nothing is a refusal.
func (in *Installer) Install(ctx context.Context, spec *Spec) (*Record, error) {
	e := in.Env
	rec, err := LoadRecord(in.StateDir)
	if err != nil {
		return nil, err
	}
	resume := rec != nil && rec.PlanHash == PlanHash(spec.Settings, spec.Verify) &&
		rec.Phase != PhaseRolledBack && rec.Phase != PhaseRollbackFailed && rec.Phase != PhaseReady
	if rec != nil && rec.Phase == PhaseRollbackFailed {
		return nil, roles.Deterministic(roles.ClassPrerequisite, "unbound_rollback", fmt.Errorf("an earlier installation could not be fully rolled back: %s. Remove the leftover packages by hand, then retry", rec.Failure))
	}
	if !resume {
		in.say("installing", "checking this host")
		f, err := e.Gather(ctx, spec.Settings.Port)
		if err != nil {
			return nil, err
		}
		if refs := Refusals(f, spec.Settings); len(refs) > 0 {
			var parts []string
			for _, r := range refs {
				parts = append(parts, r.String())
			}
			return nil, roles.Deterministic(roles.ClassPolicy, "unbound_preflight", errors.New("installation refused, nothing was changed: "+strings.Join(parts, "; ")))
		}
		if f.DpkgBusy != "" {
			return nil, fmt.Errorf("the package manager is busy (%s is locked); will retry", f.DpkgBusy) // transient
		}
		rec = &Record{Version: 1, PlanHash: PlanHash(spec.Settings, spec.Verify), Phase: PhasePlanned, Platform: f.Platform,
			IPv6: ListenIPv6(spec.Settings, f), ResolvBefore: f.ResolvConf, OtherListeners: f.Listeners, BootID: bootID(e),
			StartedAt: e.now().UTC().Format(time.RFC3339), Settings: spec.Settings}
		if err := rec.Save(in.StateDir); err != nil {
			return nil, err
		}
	}
	fail := func(err error) (*Record, error) { return nil, in.rollback(ctx, rec, err) }

	// download (idempotent; also computes the closure when the record has none)
	if len(rec.Closure) == 0 {
		in.say("installing", "refreshing package lists")
		var uerr error
		for attempt := 0; attempt < 3; attempt++ { // a mirror that is mid-sync fails one update and serves the next
			if _, uerr = in.run(ctx, "apt-get", "-o", "DPkg::Lock::Timeout=120", "-q", "update"); uerr == nil {
				break
			}
			in.Env.sleep(10 * time.Second)
		}
		if err := uerr; err != nil {
			return in.cleanFail(rec, fmt.Errorf("package lists could not be refreshed: %w", err))
		}
		sim, err := in.run(ctx, "apt-get", append([]string{"-s", "-o", "DPkg::Lock::Timeout=120", "install", "--no-install-recommends"}, Packages...)...)
		if err != nil {
			return in.cleanFail(rec, fmt.Errorf("the packages cannot be installed: %w", err))
		}
		cl, err := Closure(sim)
		if err != nil {
			return in.cleanFail(rec, err)
		}
		rec.Closure = cl
		have := map[string]bool{}
		for _, c := range cl {
			have[c.Name] = true
			rec.Installed = append(rec.Installed, c.Name)
		}
		for _, p := range Packages {
			if !have[p] {
				rec.Preexisting = append(rec.Preexisting, p)
			}
		}
		if err := rec.Save(in.StateDir); err != nil {
			return nil, err
		}
	}
	var names []string
	for _, c := range rec.Closure {
		names = append(names, c.Name)
	}
	if rec.Phase == PhasePlanned {
		in.say("installing", "downloading "+strings.Join(names, ", "))
		args := append([]string{"-o", "DPkg::Lock::Timeout=120", "install", "--download-only", "-y", "--no-install-recommends"}, names...)
		if _, err := in.run(ctx, "apt-get", args...); err != nil {
			return in.cleanFail(rec, fmt.Errorf("download failed: %w", err))
		}
		rec.Phase = PhaseDownloaded
		_ = rec.Save(in.StateDir)
	}

	// unpack without configuring: nothing can start
	if rec.Phase == PhaseDownloaded {
		in.say("installing", "unpacking packages (not starting anything)")
		var debs []string
		for _, c := range rec.Closure {
			if st := in.pkgState(ctx, c.Name); st == "ii" || st == "iU" {
				continue
			}
			m, _ := filepath.Glob(e.path("/var/cache/apt/archives/" + debGlob(c.Name, c.Version)))
			if len(m) == 0 {
				return fail(fmt.Errorf("the downloaded package file for %s %s is missing", c.Name, c.Version))
			}
			debs = append(debs, strings.TrimPrefix(m[0], e.Root))
		}
		if len(debs) > 0 {
			if _, err := in.run(ctx, "dpkg", append([]string{"--unpack"}, debs...)...); err != nil {
				return fail(fmt.Errorf("unpacking failed: %w", err))
			}
		}
		rec.Phase = PhaseUnpacked
		_ = rec.Save(in.StateDir)
	}

	// the agent-owned configuration, written before anything is configured
	hints := e.exists(RootHints)
	frag := Generate(Params{Settings: spec.Settings, IPv6: rec.IPv6, Hints: hints, PlanHash: rec.PlanHash})
	sum := sha256.Sum256([]byte(frag))
	if rec.Phase == PhaseUnpacked || rec.Phase == PhaseDeps {
		in.say("configuring", "writing the loopback-only configuration")
		if err := os.MkdirAll(e.path(ConfDir), 0o755); err != nil {
			return fail(err)
		}
		if err := config.WriteFileAtomic(e.path(Fragment), []byte(frag), 0o644); err != nil {
			return fail(err)
		}
		rec.FragmentSHA = hex.EncodeToString(sum[:])
		_ = rec.Save(in.StateDir)
	}

	if rec.Phase == PhaseUnpacked {
		var rest []string
		for _, n := range names {
			if n != "unbound" {
				rest = append(rest, n)
			}
		}
		if len(rest) > 0 {
			if _, err := in.run(ctx, "dpkg", append([]string{"--configure"}, rest...)...); err != nil {
				return fail(fmt.Errorf("configuring the supporting packages failed: %w", err))
			}
		}
		rec.Phase = PhaseDeps
		_ = rec.Save(in.StateDir)
	}

	if rec.Phase == PhaseDeps {
		// trust-anchor material and the generated options are proven BEFORE the service can start
		in.say("configuring", "checking the trust anchor and the configuration")
		b, err := e.read(RootKeyPkg)
		if err != nil {
			return fail(fmt.Errorf("the root trust anchor %s is missing: %w", RootKeyPkg, err))
		}
		if err := rootKeyOK(b); err != nil {
			return fail(fmt.Errorf("the root trust anchor %s is not usable: %w", RootKeyPkg, err))
		}
		stage, err := os.MkdirTemp(e.path("/run"), "adguard-admin-unbound-")
		if err != nil {
			stage, err = os.MkdirTemp("", "adguard-admin-unbound-")
			if err != nil {
				return fail(err)
			}
		}
		defer os.RemoveAll(stage)
		sp := filepath.Join(stage, "stage.conf")
		if err := os.WriteFile(sp, []byte(StagedCheck(frag)), 0o600); err != nil {
			return fail(err)
		}
		if _, err := in.run(ctx, "unbound-checkconf", strings.TrimPrefix(sp, e.Root)); err != nil {
			return fail(fmt.Errorf("the generated configuration is not valid: %w", err))
		}
		in.say("starting", "starting Unbound on loopback")
		if _, err := in.run(ctx, "dpkg", "--configure", "unbound"); err != nil {
			return fail(fmt.Errorf("configuring unbound failed: %w", err))
		}
		rec.Phase = PhaseStarted
		_ = rec.Save(in.StateDir)
	}

	if rec.Phase == PhaseStarted {
		// the resolvconf integration must not redirect the host's resolver
		if out, _, _ := e.Run.Run(ctx, "systemctl", "is-enabled", "unbound-resolvconf.service"); strings.TrimSpace(string(out)) == "enabled" {
			if _, err := in.run(ctx, "systemctl", "disable", "unbound-resolvconf.service"); err != nil {
				return fail(fmt.Errorf("could not disable the package's resolvconf integration: %w", err))
			}
			rec.ResolvconfUnitDisabled = true
			_ = rec.Save(in.StateDir)
		}
		// The package's own post-install script starts the service only when systemd is fully up and no policy-rc.d forbids it. The
		// loopback-only configuration is in place by now, so starting it here, deliberately, is safe; the check below judges the result.
		if out, _, _ := e.Run.Run(ctx, "systemctl", "is-active", "unbound"); strings.TrimSpace(string(out)) != "active" {
			in.say("starting", "starting Unbound on loopback")
			_, _ = in.run(ctx, "systemctl", "start", "unbound")
		}
		if !in.waitActive(ctx) {
			why := "unbound.service did not become active"
			out, _, _ := e.Run.Run(ctx, "journalctl", "-u", "unbound", "-n", "12", "--no-pager", "-o", "cat")
			if len(out) == 0 { // no journal (a container, say): the unit's own status still names the failure
				out, _, _ = e.Run.Run(ctx, "systemctl", "status", "unbound", "--no-pager", "-l")
			}
			if len(out) > 0 {
				why += ": " + strings.Join(strings.Fields(string(out)), " ")
				if len(why) > 900 {
					why = why[:900]
				}
			}
			return fail(errors.New(why))
		}
		in.say("verifying", "checking sockets, trust anchor and resolution")
		rep := e.Verify(ctx, spec, rec, true)
		// A cold resolver needs a moment to resolve from the root (and a slow or filtered network needs longer): when ONLY the
		// network checks are failing, look again a few times before reporting "not verified". Anything else is judged at once.
		for attempt := 0; attempt < DNSWarmupAttempts && rep.Unsafe == "" && !rep.Ready && onlyDNSFailing(rep); attempt++ {
			in.say("verifying", "waiting for the first resolutions to complete")
			e.sleep(DNSWarmupPause)
			rep = e.Verify(ctx, spec, rec, true)
		}
		if rep.Unsafe != "" {
			return fail(errors.New("unsafe listener: " + rep.Unsafe))
		}
		for _, id := range []string{"package_installed", "config_valid", "process_running", "sockets_expected", "trust_anchor", "resolver_preserved", "enabled_at_boot", "configuration_ownership"} {
			if c, ok := rep.Get(id); ok && c.Status != Passed {
				return fail(fmt.Errorf("%s: %s", id, c.Detail))
			}
		}
		// resolution and DNSSEC may fail for reasons outside the host (no outbound DNS): that is NOT a reason to remove the packages;
		// the role reports "installed, not verified" and keeps verifying.
		rec.LastDNSCheck = rep.CheckedAt
		if !rep.Ready {
			_ = rec.Save(in.StateDir)
			var why []string
			for _, c := range rep.Checks {
				if c.Status == Failed && !c.Advisory {
					why = append(why, c.ID+": "+c.Detail)
				}
			}
			return rec, &NotVerified{Report: rep, Why: strings.Join(why, "; ")}
		}
		rec.Phase, rec.ReadyAt = PhaseReady, e.now().UTC().Format(time.RFC3339)
		if err := rec.Save(in.StateDir); err != nil {
			return nil, err
		}
	}
	return rec, nil
}

// NotVerified is returned when the packages are installed and running safely but resolution or DNSSEC is not yet proven. The
// installation is kept and verified again; it is never reported as ready.
type NotVerified struct {
	Report Report
	Why    string
}

func (n *NotVerified) Error() string { return "installed but not verified: " + n.Why }

func (in *Installer) pkgState(ctx context.Context, name string) string {
	out, _, _ := in.Env.Run.Run(ctx, "dpkg-query", "-W", "-f", "${db:Status-Abbrev}", name)
	return strings.TrimSpace(string(out))
}

// cleanFail ends a run that changed nothing on the host: the record is removed so the next attempt starts clean.
func (in *Installer) cleanFail(rec *Record, err error) (*Record, error) {
	_ = os.Remove(filepath.Join(in.StateDir, "install.json"))
	return nil, err
}

// rollback returns the host to its state before the installation: it stops and disables the unit, removes the agent's fragment and
// purges ONLY the packages this installation added. It never touches a package that was there before.
func (in *Installer) rollback(ctx context.Context, rec *Record, cause error) error {
	e := in.Env
	in.say("installing", "installation failed, restoring the host")
	_, _, _ = e.Run.Run(ctx, "systemctl", "stop", "unbound")
	_, _, _ = e.Run.Run(ctx, "systemctl", "disable", "unbound")
	if b, err := e.read(Fragment); err == nil && strings.HasPrefix(string(b), MarkerPrefix) {
		_ = os.Remove(e.path(Fragment))
	}
	var purge []string
	for i := len(rec.Installed) - 1; i >= 0; i-- {
		if st := in.pkgState(ctx, rec.Installed[i]); st != "" && !strings.HasPrefix(st, "un") && !strings.HasPrefix(st, "pn") {
			purge = append(purge, rec.Installed[i])
		}
	}
	var perr error
	if len(purge) > 0 {
		_, perr = in.run(ctx, "dpkg", append([]string{"--purge"}, purge...)...)
	}
	_ = os.Remove(e.path(ConfDir))
	if perr != nil {
		rec.Phase, rec.Failure = PhaseRollbackFailed, cause.Error()+"; purge failed: "+perr.Error()
		_ = rec.Save(in.StateDir)
		return roles.Deterministic(roles.ClassPrerequisite, "unbound_rollback", fmt.Errorf("installation failed (%v) and the rollback could not remove %s: %v", cause, strings.Join(purge, ", "), perr))
	}
	rec.Phase, rec.Failure = PhaseRolledBack, cause.Error()
	_ = rec.Save(in.StateDir)
	return roles.Deterministic(roles.ClassRejected, "unbound_install", fmt.Errorf("installation failed and was rolled back, the host is as it was: %v", cause))
}

// DNSWarmupAttempts and DNSWarmupPause bound how long the first verification waits for a cold resolver before it reports "installed,
// not verified" (the role then keeps retrying on its own schedule).
const (
	DNSWarmupAttempts = 3
	DNSWarmupPause    = 10 * time.Second
)

func onlyDNSFailing(r Report) bool {
	failed := 0
	for _, c := range r.Checks {
		if c.Status != Failed || c.Advisory {
			continue
		}
		failed++
		if c.ID != "resolution" && c.ID != "dnssec_valid" && c.ID != "dnssec_bogus" {
			return false
		}
	}
	return failed > 0
}
