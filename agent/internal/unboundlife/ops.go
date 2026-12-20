package unboundlife

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/roles/unbound"
)

// DoTDropIn is the C6 drop-in. While it exists the lifecycle actions that would take Unbound away are refused: DoT would lose its resolver.
const DoTDropIn = unbound.ConfDir + "/91-adguard-admin-dot.conf"

// Request is what the manager sends. It names a kind and an approval; it carries no path, command or package name.
type Request struct {
	OperationID string `json:"operation_id"`
	Kind        string `json:"kind"`
	PreviewHash string `json:"preview_hash"`
	Confirm     string `json:"confirm"` // uninstall only: the typed confirmation
	ApprovedBy  string `json:"approved_by"`
}

// PkgPlan is one package change of an update plan.
type PkgPlan struct {
	Name string `json:"name"`
	From string `json:"from"`
	To   string `json:"to"`
	// Rollback is the honest statement about going back to From.
	Rollback RollbackInfo `json:"rollback"`
}

// RollbackInfo says whether the previous package version can be installed again, and how that was found out.
type RollbackInfo struct {
	Available bool   `json:"available"`
	Basis     string `json:"basis"` // what was checked
	Detail    string `json:"detail"`
}

// Preview is a read-only plan. Its Hash binds an approval to exactly this plan on exactly this host state.
type Preview struct {
	Kind          string    `json:"kind"`
	Hash          string    `json:"hash"`
	Allowed       bool      `json:"allowed"`
	Refusals      []string  `json:"refusals"`
	Warnings      []string  `json:"warnings"`
	Steps         []string  `json:"steps"`
	Packages      []PkgPlan `json:"packages,omitempty"`
	Remove        []string  `json:"remove,omitempty"`
	Security      bool      `json:"security_update"`
	Policy        Policy    `json:"policy"`
	ConfigRestore string    `json:"config_rollback"` // what happens to the configuration if verification fails
	PackageRoll   string    `json:"package_rollback"`
	Confirm       string    `json:"confirm_phrase,omitempty"`
}

var (
	instLine = regexp.MustCompile(`^(Inst|Remv|Conf) (\S+)(?: \[([^\]]+)\])?(?: \(([^ )]+))?`)
	// pkgNameRe guards every name that reaches a command line.
	pkgNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*$`)
	verRe     = regexp.MustCompile(`^[0-9][A-Za-z0-9.+~:-]*$`)
)

// simChange is one line of an apt simulation.
type simChange struct{ Op, Name, From, To string }

// ParseSim reads `apt-get -s` output.
func ParseSim(out string) []simChange {
	var res []simChange
	for _, l := range strings.Split(out, "\n") {
		m := instLine.FindStringSubmatch(strings.TrimSpace(l))
		if m == nil || m[1] == "Conf" {
			continue
		}
		res = append(res, simChange{Op: m[1], Name: m[2], From: m[3], To: m[4]})
	}
	return res
}

func (e Env) simulate(ctx context.Context, args ...string) ([]simChange, error) {
	out, err := e.apt(ctx, append([]string{"-s", "-q"}, args...)...)
	if err != nil {
		return nil, err
	}
	return ParseSim(out), nil
}

func (e Env) rollbackInfo(ctx context.Context, p Pkg) RollbackInfo {
	if !p.fetchable(p.Installed) {
		return RollbackInfo{Basis: "apt version table", Detail: "version " + p.Installed + " is no longer offered by any configured archive; a package rollback is not available"}
	}
	if !verRe.MatchString(p.Installed) {
		return RollbackInfo{Basis: "version syntax", Detail: "the installed version string is not one this agent will pass to apt"}
	}
	plan, err := e.simulate(ctx, "install", "--allow-downgrades", "--no-install-recommends", p.Name+"="+p.Installed)
	if err != nil {
		return RollbackInfo{Basis: "apt-get -s", Detail: "the exact-version reinstall of " + p.Installed + " could not be simulated: " + err.Error()}
	}
	for _, c := range plan {
		if !IsFamily(c.Name) || c.Op == "Remv" {
			return RollbackInfo{Basis: "apt-get -s", Detail: "returning to " + p.Installed + " would also change " + c.Name + "; not offered"}
		}
	}
	return RollbackInfo{Available: true, Basis: "apt-get -s", Detail: "version " + p.Installed + " is still offered by a configured archive and the exact-version reinstall simulated cleanly; this is a simulation, not a guarantee"}
}

func hashOf(p Preview, f Facts) string {
	b, _ := json.Marshal(struct {
		Kind     string
		Packages []PkgPlan
		Remove   []string
		Steps    []string
		Policy   string
		Config   string
		Phase    string
	}{p.Kind, p.Packages, p.Remove, p.Steps, f.Policy.Digest, f.ConfigDigest, f.Phase})
	return sum(string(b))
}

func (e Env) unattendedWarning(p Policy) []string {
	w := []string{}
	if p.UnattendedInstalled {
		w = append(w, "unattended-upgrades is installed on this host (unit "+p.UnattendedEnabled+"); AdGuard Admin neither enables nor disables it, and it may still upgrade Unbound by its own policy")
	}
	if len(p.Held) > 0 {
		w = append(w, "packages on hold on this host: "+strings.Join(p.Held, ", ")+"; holds are never changed")
	}
	return w
}

// Preview plans an action and writes nothing.
func (e Env) Preview(ctx context.Context, kind string) (Preview, error) {
	f := e.Facts(ctx)
	p := Preview{Kind: kind, Policy: f.Policy, Refusals: []string{}, Warnings: e.unattendedWarning(f.Policy), Steps: []string{}}
	refuse := func(s string) { p.Refusals = append(p.Refusals, s) }
	if f.DpkgBusy != "" {
		refuse("the package system is in use by another process (" + f.DpkgBusy + "); try again when it has finished")
	}
	rec, rerr := unbound.LoadRecord(e.StateDir)
	if rerr != nil {
		refuse(rerr.Error())
	}
	switch kind {
	case KindUpdate:
		e.planUpdate(ctx, &p, f, rec, refuse)
	case KindRelease:
		e.needDisabled(&p, refuse)
		if rec == nil || rec.Phase != unbound.PhaseReady {
			refuse("there is no managed Unbound installation on this host to release")
		}
		p.Steps = []string{"stop managing this installation: the installation record is archived", "Unbound keeps running with its current configuration; no file, package or service is changed"}
		p.ConfigRestore, p.PackageRoll = "nothing is changed", "not applicable"
	case KindRemoveConfig:
		e.planRemoveConfig(&p, f, rec, refuse)
	case KindUninstall:
		e.planUninstall(ctx, &p, f, rec, refuse)
	default:
		return p, refuseErr("unknown action %q", kind)
	}
	p.Allowed = len(p.Refusals) == 0
	p.Hash = hashOf(p, f)
	return p, nil
}

func refuseErr(format string, a ...any) error { return refuse(format, a...) }

func (e Env) planUpdate(ctx context.Context, p *Preview, f Facts, rec *unbound.Record, refuse func(string)) {
	p.ConfigRestore = "the configuration files are copied first and put back if verification fails"
	if rec == nil || rec.Phase != unbound.PhaseReady {
		refuse("package updates are offered for a managed Unbound installation only")
		return
	}
	var todo []Pkg
	var names []string
	for _, pk := range f.Packages {
		if !pk.NeedsUpdate() {
			continue
		}
		if pk.Held {
			refuse(pk.Name + " is on hold on this host; the hold is not changed, so it is not updated")
			continue
		}
		if !pkgNameRe.MatchString(pk.Name) || !verRe.MatchString(pk.Candidate) {
			refuse("the package name or version of " + pk.Name + " is not one this agent will pass to apt")
			continue
		}
		todo = append(todo, pk)
		names = append(names, pk.Name+"="+pk.Candidate)
	}
	if len(todo) == 0 && len(p.Refusals) == 0 {
		refuse("no newer Unbound package version is offered; run the update check first to refresh the package index")
	}
	if len(todo) == 0 {
		return
	}
	plan, err := e.simulate(ctx, append([]string{"install", "--only-upgrade", "--no-install-recommends"}, names...)...)
	if err != nil {
		refuse("the update could not be simulated: " + err.Error())
		return
	}
	allowed := map[string]bool{}
	for _, t := range todo {
		allowed[t.Name] = true
	}
	for _, c := range plan {
		switch {
		case c.Op == "Remv":
			refuse("the update would remove " + c.Name + "; refused")
		case !IsFamily(c.Name):
			refuse("the update would also change " + c.Name + ", which is not an Unbound package; this is not a general upgrade, refused")
		case !allowed[c.Name] && c.Op == "Inst":
			refuse("the update would also change " + c.Name + " beyond the versions shown; refused")
		}
	}
	for _, t := range todo {
		pp := PkgPlan{Name: t.Name, From: t.Installed, To: t.Candidate, Rollback: e.rollbackInfo(ctx, t)}
		p.Packages = append(p.Packages, pp)
		if t.Security {
			p.Security = true
		}
	}
	avail, none := 0, 0
	for _, pp := range p.Packages {
		if pp.Rollback.Available {
			avail++
		} else {
			none++
		}
	}
	switch {
	case none == 0:
		p.PackageRoll = "if verification fails the previous package versions are installed again (offered by the archive and simulated now; not guaranteed)"
	case avail == 0:
		p.PackageRoll = "a package rollback is not available; if verification fails only the configuration is put back and the new package stays installed"
		p.Warnings = append(p.Warnings, "a package rollback is not available for this update")
	default:
		p.PackageRoll = "a package rollback is available for some packages only; if verification fails the configuration is put back and the packages that can go back do"
		p.Warnings = append(p.Warnings, "a package rollback is not available for every package of this update")
	}
	p.Steps = []string{"copy the Unbound configuration files", "install exactly the listed versions with apt-get install --only-upgrade", "check the configuration, restart Unbound and verify it fully", "on a failed verification: " + p.PackageRoll}
}

// needDisabled refuses an action that ends the installation while the desired state still asks for it: the next convergence would otherwise
// install it again.
func (e Env) needDisabled(p *Preview, refuse func(string)) {
	if e.SpecEnabled == nil || e.SpecEnabled() {
		refuse("the desired state of this host still asks for a managed Unbound; turn the managed Unbound off in the desired state first, otherwise it would be installed again")
	}
}

func (e Env) planRemoveConfig(p *Preview, f Facts, rec *unbound.Record, refuse func(string)) {
	e.needDisabled(p, refuse)
	p.ConfigRestore, p.PackageRoll = "the fragment is put back if Unbound does not verify afterwards", "not applicable"
	if rec == nil || rec.Phase != unbound.PhaseReady {
		refuse("there is no managed Unbound installation on this host")
		return
	}
	if _, err := os.Stat(e.fs(DoTDropIn)); err == nil {
		refuse("DoT is configured through " + filepath.Base(DoTDropIn) + "; disable DoT first")
	}
	b, err := os.ReadFile(e.fs(unbound.Fragment))
	switch {
	case err != nil:
		refuse("the managed fragment is not present")
	case !strings.HasPrefix(string(b), unbound.Marker):
		refuse("the fragment no longer carries the agent's marker; it is not removed")
	case rec.FragmentSHA != "" && fileSHA(b) != rec.FragmentSHA:
		refuse("the fragment was changed after it was installed; it is not removed")
	}
	p.Warnings = append(p.Warnings, "Unbound keeps running after the removal, with its default configuration: it may then answer on other interfaces than loopback only if the distribution default does so")
	p.Steps = []string{"copy the fragment", "remove only the managed fragment", "check the configuration and reload Unbound", "verify that Unbound is still active; put the fragment back if it is not", "archive the installation record"}
}

func fileSHA(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func (e Env) planUninstall(ctx context.Context, p *Preview, f Facts, rec *unbound.Record, refuse func(string)) {
	p.Confirm = ConfirmUninstall
	e.needDisabled(p, refuse)
	p.ConfigRestore, p.PackageRoll = "a backup of the configuration files is kept; removed packages are not reinstalled automatically", "not applicable"
	if rec == nil || rec.Phase != unbound.PhaseReady {
		refuse("uninstall is offered for an installation made by AdGuard Admin only; this host has none")
		return
	}
	if _, err := os.Stat(e.fs(DoTDropIn)); err == nil {
		refuse("DoT is configured through " + filepath.Base(DoTDropIn) + "; disable DoT first")
	}
	if len(rec.Installed) == 0 {
		refuse("this installation did not add any package (everything was there before), so there is nothing to uninstall; use release or remove-config")
		return
	}
	var rm []string
	for _, n := range rec.Installed {
		if !IsFamily(n) || !pkgNameRe.MatchString(n) {
			refuse("the installation record names " + n + ", which is not an Unbound package; refused")
			continue
		}
		rm = append(rm, n)
	}
	sort.Strings(rm)
	p.Remove = rm
	if len(p.Refusals) > 0 {
		return
	}
	plan, err := e.simulate(ctx, append([]string{"remove", "--no-install-recommends"}, rm...)...)
	if err != nil {
		refuse("the removal could not be simulated: " + err.Error())
		return
	}
	want := map[string]bool{}
	for _, n := range rm {
		want[n] = true
	}
	for _, c := range plan {
		if c.Op == "Remv" && !want[c.Name] {
			refuse("removing Unbound would also remove " + c.Name + "; refused")
		}
	}
	if b, err := os.ReadFile(e.fs("/etc/resolv.conf")); err == nil && resolvLoopbackOnly(string(b)) {
		p.Warnings = append(p.Warnings, "/etc/resolv.conf points only at a loopback address; name resolution on this host may stop working when Unbound is removed. The file is not changed by this action")
	}
	p.Warnings = append(p.Warnings, "packages that were already on the host before this installation, and packages installed only as dependencies, are left in place; no autoremove is run, configuration files of purged packages are not purged")
	p.Steps = []string{"back up the Unbound configuration files (no private keys)", "remove exactly: " + strings.Join(rm, ", ") + " (apt-get remove, not purge, no autoremove)", "leave /etc/resolv.conf, systemd-resolved and policy-rc.d untouched", "archive the installation record"}
}

func resolvLoopbackOnly(s string) bool {
	n, lo := 0, 0
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && f[0] == "nameserver" {
			n++
			if strings.HasPrefix(f[1], "127.") || f[1] == "::1" {
				lo++
			}
		}
	}
	return n > 0 && n == lo
}

// ---- operation records -----------------------------------------------------------------------------------------------------------------

// Outcomes of an operation.
const (
	OutDone       = "done"
	OutRolledBack = "rolled_back"
	OutConfigOnly = "config_restored_package_kept"
	OutFailed     = "failed"
	OutRefused    = "refused"
	OutStale      = "stale"
	OutAbandoned  = "abandoned"
)

// Op is the durable record of one action.
type Op struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	Request   Request   `json:"request"`
	Phase     string    `json:"phase"`
	Outcome   string    `json:"outcome,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	Preview   *Preview  `json:"preview,omitempty"`
	Backup    string    `json:"backup_dir,omitempty"`
	Rollback  *RollOut  `json:"rollback,omitempty"`
	Packages  []PkgPlan `json:"packages,omitempty"`
	StartedAt string    `json:"started_at"`
	EndedAt   string    `json:"ended_at,omitempty"`
}

// RollOut says what the rollback honestly did.
type RollOut struct {
	PackagesRestored bool   `json:"packages_restored"`
	ConfigRestored   bool   `json:"config_restored"`
	VerifiedAfter    bool   `json:"verified_after"`
	Detail           string `json:"detail"`
}

// Terminal says the operation has an outcome.
func (o Op) Terminal() bool { return o.Outcome != "" }

var idRe = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)

func (e Env) opsDir() string { return filepath.Join(e.StateDir, "lifeops") }

func (e Env) saveOp(o *Op) error {
	if err := os.MkdirAll(e.opsDir(), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(o, "", "  ")
	return config.WriteFileAtomic(filepath.Join(e.opsDir(), o.ID+".json"), b, 0o600)
}

// Operation reads one record.
func (e Env) Operation(id string) (*Op, error) {
	if !idRe.MatchString(id) {
		return nil, ErrNotFound
	}
	b, err := os.ReadFile(filepath.Join(e.opsDir(), id+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var o Op
	if err := json.Unmarshal(b, &o); err != nil {
		return nil, err
	}
	return &o, nil
}

// Operations lists the newest records.
func (e Env) Operations(limit int) []Op {
	ents, _ := os.ReadDir(e.opsDir())
	var res []Op
	for i := len(ents) - 1; i >= 0 && len(res) < limit; i-- {
		if o, err := e.Operation(strings.TrimSuffix(ents[i].Name(), ".json")); err == nil {
			res = append(res, *o)
		}
	}
	if res == nil {
		res = []Op{}
	}
	sort.Slice(res, func(i, j int) bool { return res[i].StartedAt > res[j].StartedAt })
	return res
}

// Begin validates a request against a fresh preview and records it. It changes nothing on the host. A repeated operation id returns the
// existing record, so a retried request never repeats an action.
func (e Env) Begin(ctx context.Context, r Request) (*Op, bool, error) {
	if !idRe.MatchString(r.OperationID) {
		return nil, false, refuseErr("the operation id is missing or malformed")
	}
	if old, err := e.Operation(r.OperationID); err == nil {
		return old, true, nil
	}
	if r.ApprovedBy == "" || len(r.ApprovedBy) > 128 {
		return nil, false, refuseErr("an approving operator is required")
	}
	pv, err := e.Preview(ctx, r.Kind)
	if err != nil {
		return nil, false, err
	}
	op := &Op{ID: r.OperationID, Kind: r.Kind, Request: r, Phase: "approved", StartedAt: e.now().UTC().Format("2006-01-02T15:04:05Z"), Preview: &pv}
	fail := func(out, why string, wrap error) (*Op, bool, error) {
		op.Outcome, op.Detail, op.EndedAt = out, why, op.StartedAt
		_ = e.saveOp(op)
		return op, false, wrap
	}
	if r.PreviewHash == "" || r.PreviewHash != pv.Hash {
		return fail(OutStale, "the host or the plan changed since the preview was shown; nothing was changed", fmt.Errorf("%w: the plan changed since the preview", ErrStale))
	}
	if !pv.Allowed {
		return fail(OutRefused, strings.Join(pv.Refusals, "; "), refuseErr("%s", strings.Join(pv.Refusals, "; ")))
	}
	if r.Kind == KindUninstall && r.Confirm != ConfirmUninstall {
		return fail(OutRefused, "the typed confirmation does not match", refuseErr("the typed confirmation does not match"))
	}
	op.Packages = pv.Packages
	if err := e.saveOp(op); err != nil {
		return nil, false, err
	}
	return op, false, nil
}

func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
