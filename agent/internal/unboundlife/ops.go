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
	"strconv"
	"strings"

	"adguard-admin/agent/internal/roles/unbound"
)

// DoTDropIn is the C6 drop-in. While it exists the lifecycle actions that would take Unbound away are refused: DoT would lose its resolver.
// DoTPort is the fixed DoT port of C6.
const DoTPort = 8535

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
	Kind          string       `json:"kind"`
	Hash          string       `json:"hash"`
	Allowed       bool         `json:"allowed"`
	Refusals      []string     `json:"refusals"`
	Warnings      []string     `json:"warnings"`
	Steps         []string     `json:"steps"`
	Packages      []PkgPlan    `json:"packages,omitempty"`
	Remove        []string     `json:"remove,omitempty"`
	Retained      []Retained   `json:"retained_packages,omitempty"` // recorded packages that an uninstall leaves installed, and why
	Security      bool         `json:"security_update"`
	Policy        Policy       `json:"policy"`
	ConfigCheck   *ConfigCheck `json:"config_check,omitempty"`
	ConfigRestore string       `json:"config_rollback"` // what happens to the configuration if verification fails
	PackageRoll   string       `json:"package_rollback"`
	Confirm       string       `json:"confirm_phrase,omitempty"`
}

// Retained is a package the installation record names that an uninstall does not touch: a dependency outside the Unbound family, or a package
// that was on the host before. It stays installed; the version is what the inventory shows now ("" when it is not installed any more).
type Retained struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Why     string `json:"why"`
}

var (
	// pkgNameRe guards every name that reaches a command line.
	pkgNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*$`)
	verRe     = regexp.MustCompile(`^[0-9][A-Za-z0-9.+~:-]*$`)
)

// rollbackInfo says whether the previous version could be installed again. Before an update it can only be found out that an archive still
// offers that exact version: whether the downgrade then works is simulated again immediately before it would run, and the package files
// are fetched before the update starts so that an archive that drops them later does not matter. Never a guarantee.
func (e Env) rollbackInfo(ctx context.Context, p Pkg) RollbackInfo {
	if !p.fetchable(p.Installed) {
		return RollbackInfo{Basis: "apt version table", Detail: "version " + p.Installed + " is no longer offered by any configured archive; a package rollback is not available"}
	}
	if !verRe.MatchString(p.Installed) {
		return RollbackInfo{Basis: "version syntax", Detail: "the installed version string is not one this agent will pass to apt"}
	}
	return RollbackInfo{Available: true, Basis: "apt version table",
		Detail: "version " + p.Installed + " is offered by a configured archive now. Its package file is fetched before the update starts, and the downgrade is simulated again and must be exactly this package, immediately before it would run; it can still be refused then. Not a guarantee"}
}

func hashOf(p Preview, f Facts) string {
	b, _ := json.Marshal(struct {
		Kind     string
		Packages []PkgPlan
		Remove   []string
		Retained []Retained
		Steps    []string
		Policy   string
		Config   string
		Phase    string
		Effect   *ConfigCheck
	}{p.Kind, p.Packages, p.Remove, p.Retained, p.Steps, f.Policy.Digest, f.ConfigDigest, f.Phase, p.ConfigCheck})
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
	if kind != KindRelease && len(f.Unclean) > 0 {
		refuse("these Unbound packages are not cleanly installed: " + strings.Join(f.Unclean, ", ") + "; repair them first (for example dpkg --configure -a). Nothing is started on a half-installed package, and none of them is treated as absent")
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
		e.planRemoveConfig(ctx, &p, f, rec, refuse)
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
	want := map[string]Expect{}
	for _, t := range todo {
		want[t.Name] = Expect{From: t.Installed, To: t.Candidate}
	}
	plan, err := e.simulate(ctx, append([]string{"install", "--only-upgrade", "--no-remove", "--no-install-recommends"}, names...)...)
	if err != nil {
		refuse("the update could not be simulated: " + err.Error())
		return
	}
	for _, w := range validatePlan(plan, want) {
		refuse(w + "; this is not a general upgrade and is refused")
	}
	if len(p.Refusals) > 0 {
		return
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

func (e Env) planRemoveConfig(ctx context.Context, p *Preview, f Facts, rec *unbound.Record, refuse func(string)) {
	e.needDisabled(p, refuse)
	if e.Verify == nil {
		refuse("this agent cannot verify Unbound, so it will not change its configuration")
	}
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
	e.refuseIfDoTOpen(ctx, refuse)
	cc := e.checkWithoutFragment(ctx)
	p.ConfigCheck = &cc
	for _, r := range cc.Reasons {
		refuse(r)
	}
	if len(cc.Reasons) == 0 && cc.After.Port != cc.Before.Port {
		p.Warnings = append(p.Warnings, fmt.Sprintf("without the fragment Unbound listens on port %d instead of %d", cc.After.Port, cc.Before.Port))
	}
	p.Warnings = append(p.Warnings, "Unbound keeps running after the removal with the configuration that remains; it is no longer managed by AdGuard Admin")
	p.Steps = []string{"validate the effective configuration without the fragment (loopback only, no port conflict)", "copy the fragment", "remove only the managed fragment", "check the configuration and restart Unbound", "validate the effective configuration and the listening sockets again; put the fragment back if anything fails", "archive the installation record"}
}

// refuseIfDoTOpen refuses while Unbound listens on its DoT port: whatever uses it would lose its resolver.
func (e Env) refuseIfDoTOpen(ctx context.Context, refuse func(string)) {
	socks, err := e.sockets(ctx)
	if err != nil {
		refuse("whether DoT is in use cannot be established: " + err.Error())
		return
	}
	for _, s := range socks {
		if s.Process == "unbound" && s.Port == DoTPort {
			refuse(fmt.Sprintf("Unbound listens for DNS-over-TLS on %s:%d; disable DoT first", s.Addr, s.Port))
			return
		}
	}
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
	installedNow := map[string]string{}
	for _, pk := range f.Packages {
		installedNow[pk.Name] = pk.Installed
	}
	invNow, ierr := e.inventory(ctx)
	if ierr != nil {
		refuse("the package inventory could not be read: " + ierr.Error())
		return
	}
	pre := map[string]bool{}
	for _, n := range rec.Preexisting {
		pre[n] = true
		if !pkgNameRe.MatchString(n) {
			refuse("the installation record names the pre-existing package " + strconv.Quote(n) + ", which is not a valid package name; refused")
		}
	}
	held := map[string]bool{}
	for _, h := range f.Policy.Held {
		held[h] = true
	}
	// Only a recorded package of the Unbound family that is installed now is eligible for removal. Every other valid recorded name (a dependency that
	// came with the installation, a package that was there before) is kept and listed; a malformed name is refused, whatever it is.
	var rm []string
	seen := map[string]bool{}
	keep := func(n, why string) {
		p.Retained = append(p.Retained, Retained{Name: n, Version: strings.SplitN(invNow[n], " [", 2)[0], Why: why})
	}
	for _, n := range rec.Installed {
		if !pkgNameRe.MatchString(n) {
			refuse("the installation record names " + strconv.Quote(n) + ", which is not a valid package name; refused")
			continue
		}
		if seen[n] {
			continue
		}
		seen[n] = true
		switch {
		case pre[n]:
			keep(n, "it was on this host before the installation and is never removed")
		case !IsFamily(n):
			keep(n, "a dependency recorded with the installation that is not an Unbound package; it stays installed (no autoremove)")
		default:
			if _, ok := installedNow[n]; !ok {
				continue
			}
			if held[n] {
				refuse(n + " is on hold on this host; the hold is not changed, so it is not removed")
				continue
			}
			rm = append(rm, n)
		}
	}
	for _, n := range rec.Preexisting {
		if pkgNameRe.MatchString(n) && !seen[n] {
			seen[n] = true
			keep(n, "it was on this host before the installation and is never removed")
		}
	}
	sort.Strings(rm)
	sort.Slice(p.Retained, func(i, j int) bool { return p.Retained[i].Name < p.Retained[j].Name })
	p.Remove = rm
	if len(p.Refusals) == 0 && len(rm) == 0 {
		refuse("none of the Unbound packages this installation added is installed any more; there is nothing to remove")
	}
	e.refuseIfDoTOpen(ctx, refuse)
	if len(p.Refusals) > 0 {
		return
	}
	want := map[string]Expect{}
	for _, n := range rm {
		want[n] = Expect{From: installedNow[n]}
	}
	plan, err := e.simulate(ctx, append([]string{"remove", "--no-install-recommends"}, rm...)...)
	if err != nil {
		refuse("the removal could not be simulated: " + err.Error())
		return
	}
	for _, w := range validatePlan(plan, want) {
		refuse(w + "; refused")
	}
	if b, err := os.ReadFile(e.fs("/etc/resolv.conf")); err == nil && resolvLoopbackOnly(string(b)) {
		p.Warnings = append(p.Warnings, "/etc/resolv.conf points only at a loopback address; name resolution on this host may stop working when Unbound is removed. The file is not changed by this action")
	}
	p.Warnings = append(p.Warnings, "packages that were already on the host before this installation, and packages installed only as dependencies, are left in place; no autoremove is run, configuration files of purged packages are not purged")
	kept := []string{}
	for _, r := range p.Retained {
		kept = append(kept, r.Name)
	}
	p.Steps = []string{"back up the Unbound configuration files (no private keys)", "remove exactly: " + strings.Join(rm, ", ") + " (apt-get remove, not purge, no autoremove)",
		"leave installed: " + map[bool]string{true: strings.Join(kept, ", "), false: "(nothing else is recorded)"}[len(kept) > 0], "leave /etc/resolv.conf, systemd-resolved and policy-rc.d untouched", "archive the installation record"}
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
	ID       string     `json:"id"`
	Kind     string     `json:"kind"`
	Request  Request    `json:"request"`
	Phase    string     `json:"phase"`
	Outcome  string     `json:"outcome,omitempty"`
	Detail   string     `json:"detail,omitempty"`
	Preview  *Preview   `json:"preview,omitempty"`
	Backup   string     `json:"backup_dir,omitempty"`
	Rollback *RollOut   `json:"rollback,omitempty"`
	Retained []Retained `json:"retained_packages,omitempty"` // an uninstall: recorded packages left installed, as approved
	// Inventory is what the package inventory showed before and after: the exact differences, and the ones nobody asked for.
	Inventory *InvReport `json:"inventory,omitempty"`
	// PackageFiles are the previous package files fetched before an update, the only thing a package rollback installs from.
	PackageFiles []string `json:"package_files,omitempty"`
	// RecordProblem is set when the agent could not write this record at some point: the outcome is then still the agent's, but unproven on disk.
	RecordProblem string    `json:"record_problem,omitempty"`
	Packages      []PkgPlan `json:"packages,omitempty"`
	StartedAt     string    `json:"started_at"`
	EndedAt       string    `json:"ended_at,omitempty"`
}

// InvReport is the package inventory comparison of one operation.
type InvReport struct {
	Changes    []InvChange `json:"changes"`
	Unexpected []InvChange `json:"unexpected"`
	Checked    bool        `json:"checked"`
}

// RollOut says what the rollback honestly did.
type RollOut struct {
	PackagesRestored bool   `json:"packages_restored"`
	ConfigRestored   bool   `json:"config_restored"`
	VerifiedAfter    bool   `json:"verified_after"`
	InventoryMatches bool   `json:"inventory_matches"`
	Revalidated      string `json:"revalidation,omitempty"`
	Detail           string `json:"detail"`
}

// Terminal says the operation has an outcome.
func (o Op) Terminal() bool { return o.Outcome != "" }

var idRe = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)

func (e Env) opsDir() string { return filepath.Join(e.StateDir, "lifeops") }

// writeDurable writes a file so that it survives a crash: temporary file in the same directory, data flushed, rename, directory flushed.
func writeDurable(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	fail := func(err error) error { tmp.Close(); _ = os.Remove(name); return err }
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// saveOp writes the record durably and reads it back; it returns an error when what is on disk is not what was meant to be written.
func (e Env) saveOp(o *Op) error {
	b, _ := json.MarshalIndent(o, "", "  ")
	path := filepath.Join(e.opsDir(), o.ID+".json")
	if err := writeDurable(path, b); err != nil {
		return err
	}
	got, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if string(got) != string(b) {
		return errors.New("the operation record read back differently from what was written")
	}
	return nil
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

// Operations lists the newest records, and the names of records that could not be read (they are never silently skipped).
func (e Env) Operations(limit int) ([]Op, []string) {
	ents, _ := os.ReadDir(e.opsDir())
	var res []Op
	bad := []string{}
	for _, de := range ents {
		n := de.Name()
		if de.IsDir() || !strings.HasSuffix(n, ".json") || strings.HasSuffix(n, ".inventory.json") {
			continue
		}
		o, err := e.Operation(strings.TrimSuffix(n, ".json"))
		if err != nil {
			bad = append(bad, n)
			continue
		}
		res = append(res, *o)
	}
	sort.Slice(res, func(i, j int) bool { return res[i].StartedAt > res[j].StartedAt })
	if len(res) > limit {
		res = res[:limit]
	}
	if res == nil {
		res = []Op{}
	}
	sort.Strings(bad)
	return res, bad
}

// Begin validates a request against a fresh preview and records it. It changes nothing on the host. A repeated operation id returns the
// existing record, so a retried request never repeats an action.
func (e Env) Begin(ctx context.Context, r Request) (*Op, bool, error) {
	if !idRe.MatchString(r.OperationID) {
		return nil, false, refuseErr("the operation id is missing or malformed")
	}
	if old, err := e.Operation(r.OperationID); err == nil {
		if old.Request.Kind != r.Kind || old.Request.PreviewHash != r.PreviewHash {
			return nil, false, refuseErr("this operation id was used for a different request")
		}
		return old, true, nil
	} else if !errors.Is(err, ErrNotFound) {
		return nil, false, fmt.Errorf("the record of this operation id cannot be read, so nothing was started: %w", err)
	}
	if r.ApprovedBy == "" || len(r.ApprovedBy) > 128 {
		return nil, false, refuseErr("an approving operator is required")
	}
	pv, err := e.Preview(ctx, r.Kind)
	if err != nil {
		return nil, false, err
	}
	op := &Op{ID: r.OperationID, Kind: r.Kind, Request: r, Phase: "approved", StartedAt: e.now().UTC().Format("2006-01-02T15:04:05Z"), Preview: &pv}
	if err := os.MkdirAll(e.opsDir(), 0o700); err != nil {
		return nil, false, fmt.Errorf("the operation records cannot be kept, so nothing was started: %w", err)
	}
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
		return nil, false, fmt.Errorf("the operation record could not be written durably, so nothing was started: %w", err)
	}
	return op, false, nil
}

func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
