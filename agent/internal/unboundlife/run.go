package unboundlife

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"adguard-admin/agent/internal/roles/unbound"
)

// CheckUpdates optionally refreshes the package index (only when refresh is true: apt-get update is run because the operator asked for it, never
// on a timer) and reports installed against candidate versions. It changes no package.
func (e Env) CheckUpdates(ctx context.Context, refresh bool) (Facts, string, error) {
	note := ""
	if refresh {
		if b := e.dpkgBusy(); b != "" {
			return e.Facts(ctx), "", refuseErr("the package system is in use by another process (%s)", b)
		}
		if _, err := e.apt(ctx, "update", "-q"); err != nil {
			note = "the package index could not be refreshed completely: " + err.Error() + "; the versions below may be out of date"
		} else {
			note = "the package index was refreshed"
		}
	} else {
		note = "the package index was not refreshed; the versions below are what this host already knew"
	}
	return e.Facts(ctx), note, nil
}

// finish records the outcome. The write is retried; if it cannot be made durable the outcome is still returned, marked on the record in memory
// and in the text, and the caller sees it: an outcome that is not on disk is said to be so.
func (e Env) finish(o *Op, outcome, detail string) *Op {
	o.Outcome, o.Detail, o.Phase = outcome, detail, "done"
	o.EndedAt = e.now().UTC().Format("2006-01-02T15:04:05Z")
	var err error
	for i := 0; i < 3; i++ {
		if err = e.saveOp(o); err == nil {
			return o
		}
		e.sleep(e.poll())
	}
	o.RecordProblem = "this outcome could not be written to the operation record: " + err.Error()
	o.Detail += " (" + o.RecordProblem + ")"
	return o
}

// setPhase records progress. A failure is returned: before a change it stops the operation, after it the operation goes on and says so.
func (e Env) setPhase(o *Op, ph string) error {
	o.Phase = ph
	if err := e.saveOp(o); err != nil {
		o.RecordProblem = "the progress record could not be written (" + ph + "): " + err.Error()
		return err
	}
	return nil
}

// Run performs an approved operation. A record that already has an outcome is never run again. The plan is made again first: if the host or the
// plan is no longer what was approved, nothing runs.
func (e Env) Run(ctx context.Context, id string) (*Op, error) {
	o, err := e.Operation(id)
	if err != nil {
		return nil, err
	}
	if o.Terminal() {
		return o, nil
	}
	pv, err := e.Preview(ctx, o.Kind)
	if err != nil {
		return e.finish(o, OutRefused, "the plan could not be made again; nothing was changed: "+err.Error()), nil
	}
	if pv.Hash != o.Request.PreviewHash {
		return e.finish(o, OutStale, "the host or the plan changed between the approval and the start; nothing was changed"), nil
	}
	if !pv.Allowed {
		return e.finish(o, OutRefused, "the plan is refused now: "+strings.Join(pv.Refusals, "; ")+"; nothing was changed"), nil
	}
	o.Packages = pv.Packages
	o.Retained = pv.Retained
	switch o.Kind {
	case KindUpdate:
		return e.runUpdate(ctx, o), nil
	case KindRelease:
		return e.runRelease(o), nil
	case KindRemoveConfig:
		return e.runRemoveConfig(ctx, o), nil
	case KindUninstall:
		return e.runUninstall(ctx, o, pv.Remove), nil
	}
	return e.finish(o, OutFailed, "unknown kind"), nil
}

// archiveRecord moves the installation record aside; it is evidence of what this agent once installed, never deleted.
func (e Env) archiveRecord(reason string) error {
	src := filepath.Join(e.StateDir, "install.json")
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	name := fmt.Sprintf("install-%s-%s.json", e.now().UTC().Format("20060102T150405Z"), reason)
	dst := filepath.Join(e.StateDir, "archive", name)
	if err := writeDurable(dst, b); err != nil {
		return err
	}
	return os.Remove(src)
}

func (e Env) runRelease(o *Op) *Op {
	if err := e.archiveRecord("released"); err != nil {
		return e.finish(o, OutFailed, "the installation record could not be archived: "+err.Error())
	}
	return e.finish(o, OutDone, "this installation is no longer managed by AdGuard Admin; Unbound, its packages and its configuration were not changed")
}

// backup copies the configuration files (text only; never keys or certificates) and returns the directory.
func (e Env) backup(o *Op) (string, error) {
	dir := filepath.Join(e.StateDir, "backups", o.ID)
	for _, f := range e.configFiles() {
		b, err := os.ReadFile(e.fs(f))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return "", err
		}
		if err := writeDurable(filepath.Join(dir, strings.TrimPrefix(f, "/")), b); err != nil {
			return "", err
		}
	}
	o.Backup = dir
	return dir, nil
}

func (e Env) restore(dir string) error {
	root := filepath.Join(dir, "etc", "unbound")
	return filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		dst := e.fs("/" + rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		return writeDurable(dst, b)
	})
}

// verifyWithin gives a restarted Unbound the window to pass the full verification.
func (e Env) verifyWithin(ctx context.Context) (Verification, bool) {
	if e.Verify == nil {
		return Verification{Detail: "no verification is available on this agent"}, false
	}
	deadline := e.now().Add(e.window())
	var v Verification
	for {
		v = e.Verify(ctx)
		if v.Ready {
			return v, true
		}
		if !e.now().Before(deadline) || ctx.Err() != nil {
			return v, false
		}
		e.sleep(e.poll())
	}
}

func (e Env) active(ctx context.Context) bool {
	out, _ := e.run(ctx, "systemctl", "is-active", "unbound")
	return strings.TrimSpace(out) == "active"
}

func (e Env) invPath(o *Op) string { return filepath.Join(e.opsDir(), o.ID+".inventory.json") }

func (e Env) saveInventory(o *Op, inv Inventory) error {
	b, _ := json.Marshal(inv)
	return writeDurable(e.invPath(o), b)
}

func (e Env) loadInventory(o *Op) (Inventory, error) {
	b, err := os.ReadFile(e.invPath(o))
	if err != nil {
		return nil, err
	}
	var inv Inventory
	return inv, json.Unmarshal(b, &inv)
}

// before captures what must be true to start: the package inventory, durably, then the configuration copy. A failure here changes nothing.
func (e Env) before(ctx context.Context, o *Op) (Inventory, string) {
	inv, err := e.inventory(ctx)
	if err != nil {
		return nil, err.Error()
	}
	if err := e.saveInventory(o, inv); err != nil {
		return nil, "the package inventory could not be recorded: " + err.Error()
	}
	if _, err := e.backup(o); err != nil {
		return nil, "the configuration could not be copied first: " + err.Error()
	}
	if err := e.setPhase(o, "backed_up"); err != nil {
		return nil, "the operation record could not be written: " + err.Error()
	}
	return inv, ""
}

func (e Env) checkInventory(ctx context.Context, o *Op, before Inventory, want map[string]Expect) []InvChange {
	after, err := e.inventory(ctx)
	if err != nil {
		o.Inventory = &InvReport{Changes: []InvChange{}, Unexpected: []InvChange{{Name: "(inventory)", To: err.Error()}}}
		return o.Inventory.Unexpected
	}
	ch := diffInventory(before, after)
	un := unexpected(ch, want)
	o.Inventory = &InvReport{Changes: ch, Unexpected: un, Checked: true}
	if o.Inventory.Changes == nil {
		o.Inventory.Changes = []InvChange{}
	}
	if o.Inventory.Unexpected == nil {
		o.Inventory.Unexpected = []InvChange{}
	}
	return un
}

// ---- update ------------------------------------------------------------------------------------------------------------------------------

// fetchPrevious downloads the exact previous package files before anything changes, and checks what was downloaded.
func (e Env) fetchPrevious(ctx context.Context, o *Op) (map[string]string, string) {
	files := map[string]string{}
	dir := filepath.Join(e.opsDir(), o.ID+".pkgs")
	for _, p := range o.Packages {
		if !p.Rollback.Available {
			continue
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err.Error()
		}
		if _, err := e.aptIn(ctx, dir, "download", "-q", p.Name+"="+p.From); err != nil {
			return nil, "the previous package file of " + p.Name + " could not be fetched: " + err.Error()
		}
		ents, _ := os.ReadDir(dir)
		found := ""
		for _, de := range ents {
			if !strings.HasSuffix(de.Name(), ".deb") {
				continue
			}
			path := filepath.Join(dir, de.Name())
			out, err := e.run(ctx, "dpkg-deb", "-f", path, "Package", "Version")
			if err == nil && strings.Contains(out, "Package: "+p.Name+"\n") && strings.Contains(out+"\n", "Version: "+p.From+"\n") {
				found = path
			}
		}
		if found == "" {
			return nil, "no downloaded file is exactly " + p.Name + " " + p.From
		}
		files[p.Name] = found
	}
	return files, ""
}

func (e Env) runUpdate(ctx context.Context, o *Op) *Op {
	if e.Verify == nil {
		return e.finish(o, OutRefused, "the agent cannot verify Unbound; no package was changed")
	}
	invBefore, why := e.before(ctx, o)
	if why != "" {
		return e.finish(o, OutRefused, why+"; no package was changed")
	}
	files, why := e.fetchPrevious(ctx, o)
	if why != "" {
		return e.finish(o, OutRefused, why+"; the update was not started and no package was changed")
	}
	for _, p := range o.Packages {
		if f, ok := files[p.Name]; ok {
			o.PackageFiles = append(o.PackageFiles, f)
		}
	}
	want := map[string]Expect{}
	var specs []string
	for _, p := range o.Packages {
		specs = append(specs, p.Name+"="+p.To)
		want[p.Name] = Expect{From: p.From, To: p.To}
	}
	if err := e.setPhase(o, "installing"); err != nil {
		return e.finish(o, OutRefused, "the operation record could not be written; no package was changed: "+err.Error())
	}
	_, ierr := e.apt(ctx, append([]string{"install", "-y", "--only-upgrade", "--no-remove", "--no-install-recommends"}, specs...)...)
	var verifyErr error
	if ierr == nil {
		_ = e.setPhase(o, "installed")
		if _, err := e.run(ctx, "unbound-checkconf"); err != nil {
			verifyErr = fmt.Errorf("the configuration check failed after the update: %w", err)
		} else if _, err := e.run(ctx, "systemctl", "restart", "unbound"); err != nil {
			verifyErr = fmt.Errorf("Unbound could not be restarted: %w", err)
		} else if v, ok := e.verifyWithin(ctx); !ok {
			verifyErr = fmt.Errorf("verification failed: %s", v.Detail)
		}
	}
	if ierr == nil && verifyErr == nil {
		if un := e.checkInventory(ctx, o, invBefore, want); len(un) > 0 {
			return e.finish(o, OutFailed, "the update verified, but the package inventory shows changes nobody approved: "+renderChanges(un)+". Nothing was changed further; operator attention is needed")
		}
		return e.finish(o, OutDone, "the Unbound packages were updated to the exact versions shown; the package inventory shows no other change; Unbound verified")
	}
	cause := ierr
	if cause == nil {
		cause = verifyErr
	}
	return e.rollbackUpdate(ctx, o, invBefore, cause)
}

// rollbackUpdate is the one place a package downgrade can happen. It looks at the host again first, and only runs a plan that is exactly the
// previous versions of exactly the packages that were updated.
func (e Env) rollbackUpdate(ctx context.Context, o *Op, invBefore Inventory, cause error) *Op {
	ro := &RollOut{}
	o.Rollback = ro
	_ = e.setPhase(o, "rolling_back")
	var problems []string
	cur, err := e.inventory(ctx)
	if err != nil {
		return e.finish(o, OutFailed, "the update failed ("+cause.Error()+") and the rollback could not look at the host: "+err.Error()+". Operator attention is needed")
	}
	// the downgrade: revalidated now, against what is installed now
	var specs []string
	want := map[string]Expect{}
	for _, p := range o.Packages {
		f := ""
		for _, pf := range o.PackageFiles {
			if strings.Contains(filepath.Base(pf), p.Name+"_") {
				f = pf
			}
		}
		if !p.Rollback.Available || f == "" || cur[p.Name] == p.From {
			continue
		}
		if cur[p.Name] == "" {
			problems = append(problems, p.Name+" is not installed now; it is not installed again by a rollback")
			continue
		}
		want[p.Name] = Expect{From: invVersion(cur[p.Name]), To: p.From}
		specs = append(specs, f)
	}
	if len(specs) > 0 {
		plan, serr := e.simulate(ctx, append([]string{"install", "--allow-downgrades", "--no-remove", "--no-install-recommends"}, specs...)...)
		var bad []string
		if serr != nil {
			bad = []string{"the downgrade could not be simulated: " + serr.Error()}
		} else {
			bad = validatePlan(plan, want)
		}
		if len(bad) > 0 {
			ro.Revalidated = "refused: " + strings.Join(bad, "; ")
			problems = append(problems, "the downgrade plan was refused when it was checked again ("+strings.Join(bad, "; ")+"); no downgrade was run")
		} else {
			ro.Revalidated = "the downgrade plan was checked again against the installed versions and is exactly the previous versions of the updated packages"
			if _, err := e.apt(ctx, append([]string{"install", "-y", "--allow-downgrades", "--no-remove", "--no-install-recommends"}, specs...)...); err != nil {
				problems = append(problems, "returning to the previous package versions failed: "+err.Error())
			}
		}
	}
	if err := e.restore(o.Backup); err != nil {
		problems = append(problems, "the configuration could not be put back: "+err.Error())
	} else {
		ro.ConfigRestored = true
	}
	if _, err := e.run(ctx, "systemctl", "restart", "unbound"); err != nil {
		problems = append(problems, "Unbound could not be restarted after the rollback: "+err.Error())
	}
	_, ro.VerifiedAfter = e.verifyWithin(ctx)
	after, aerr := e.inventory(ctx)
	back := true
	for _, p := range o.Packages {
		if after[p.Name] != p.From {
			back = false
		}
	}
	ro.PackagesRestored = aerr == nil && back
	ro.InventoryMatches = aerr == nil && len(diffInventory(invBefore, after)) == 0
	if aerr == nil {
		ch := diffInventory(invBefore, after)
		o.Inventory = &InvReport{Changes: orEmpty(ch), Unexpected: []InvChange{}, Checked: true}
	}
	ro.Detail = strings.Join(problems, "; ")
	switch {
	case ro.PackagesRestored && ro.ConfigRestored && ro.VerifiedAfter && ro.InventoryMatches && len(problems) == 0:
		ro.Detail = "previous package versions installed again, configuration restored, Unbound verified, package inventory identical to before"
		return e.finish(o, OutRolledBack, "the update failed ("+cause.Error()+") and was rolled back; Unbound verifies on the previous versions and the package inventory is what it was")
	case !ro.PackagesRestored && ro.ConfigRestored && ro.VerifiedAfter && !anyDowngradeTried(o) && len(problems) == 0:
		ro.Detail = "no package rollback was available; the configuration was restored and the new package stays installed"
		return e.finish(o, OutConfigOnly, "the update failed ("+cause.Error()+"); the new package stays installed because a package rollback was not available. Unbound verifies now.")
	}
	return e.finish(o, OutFailed, "the update failed ("+cause.Error()+") and the rollback is incomplete: "+ro.Detail+" "+verifiedText(ro.VerifiedAfter)+
		fmt.Sprintf(" (packages restored: %v, configuration restored: %v, inventory identical: %v). Operator attention is needed", ro.PackagesRestored, ro.ConfigRestored, ro.InventoryMatches))
}

func orEmpty(c []InvChange) []InvChange {
	if c == nil {
		return []InvChange{}
	}
	return c
}

// anyDowngradeTried says whether a rollback was possible for at least one package (so "no package rollback available" is true only if none was).
func anyDowngradeTried(o *Op) bool {
	for _, p := range o.Packages {
		if p.Rollback.Available {
			return true
		}
	}
	return false
}

func verifiedText(ok bool) string {
	if ok {
		return "Unbound verifies now."
	}
	return "Unbound does not verify now."
}

// ---- remove configuration ----------------------------------------------------------------------------------------------------------------

// afterRemoval looks at the live host: valid configuration, an active service, loopback-only effective interfaces and loopback-only sockets.
func (e Env) afterRemoval(ctx context.Context) []string {
	var bad []string
	if !e.active(ctx) {
		bad = append(bad, "Unbound is not active")
	}
	if _, err := e.run(ctx, "unbound-checkconf"); err != nil {
		bad = append(bad, "the configuration does not validate: "+err.Error())
	}
	if ef, err := e.effective(ctx, ""); err != nil {
		bad = append(bad, err.Error())
	} else if x := externalListeners(ef); len(x) > 0 {
		bad = append(bad, "the effective configuration listens on a non-loopback address: "+strings.Join(x, ", "))
	}
	if socks, err := e.sockets(ctx); err != nil {
		bad = append(bad, err.Error())
	} else {
		for _, s := range socks {
			if s.Process == "unbound" && !isLoopbackAddr(s.Addr) {
				bad = append(bad, fmt.Sprintf("Unbound listens on %s %s:%d, which is not loopback", s.Proto, s.Addr, s.Port))
			}
		}
	}
	return bad
}

func (e Env) runRemoveConfig(ctx context.Context, o *Op) *Op {
	frag := e.fs(unbound.Fragment)
	old, err := os.ReadFile(frag)
	if err != nil {
		return e.finish(o, OutRefused, "the managed fragment could not be read; nothing was changed: "+err.Error())
	}
	if _, err := e.backup(o); err != nil {
		return e.finish(o, OutRefused, "the configuration could not be copied first; nothing was changed: "+err.Error())
	}
	if err := e.setPhase(o, "removing"); err != nil {
		return e.finish(o, OutRefused, "the operation record could not be written; nothing was changed: "+err.Error())
	}
	if err := os.Remove(frag); err != nil {
		return e.finish(o, OutFailed, "the fragment could not be removed: "+err.Error())
	}
	_ = e.setPhase(o, "removed")
	var why []string
	if _, err := e.run(ctx, "systemctl", "restart", "unbound"); err != nil {
		why = append(why, "Unbound could not be restarted: "+err.Error())
	}
	why = append(why, e.afterRemoval(ctx)...)
	if len(why) == 0 {
		if err := e.archiveRecord("config-removed"); err != nil {
			return e.finish(o, OutFailed, "the fragment was removed and Unbound is fine, but the installation record could not be archived ("+err.Error()+"); the host still holds a record of a managed installation. Operator attention is needed")
		}
		return e.finish(o, OutDone, "the managed fragment was removed; Unbound is active, its configuration validates, and it listens on loopback only; it is no longer managed. Packages were not changed")
	}
	// put the fragment back, and say exactly what came of it
	ro := &RollOut{}
	o.Rollback = ro
	var rp []string
	if err := writeDurable(frag, old); err != nil {
		rp = append(rp, "the managed fragment could not be put back: "+err.Error())
	} else if err := os.Chmod(frag, 0o644); err != nil {
		rp = append(rp, "the permissions of the fragment could not be set: "+err.Error())
	} else if got, rerr := os.ReadFile(frag); rerr != nil || string(got) != string(old) {
		rp = append(rp, "the fragment read back differently after it was put back")
	} else {
		ro.ConfigRestored = true
	}
	if _, err := e.run(ctx, "systemctl", "restart", "unbound"); err != nil {
		rp = append(rp, "Unbound could not be restarted after the fragment was put back: "+err.Error())
	}
	_, ro.VerifiedAfter = e.verifyWithin(ctx)
	if !ro.VerifiedAfter {
		rp = append(rp, "Unbound does not verify after the fragment was put back")
	}
	ro.Detail = strings.Join(rp, "; ")
	if ro.ConfigRestored && ro.VerifiedAfter && len(rp) == 0 {
		ro.Detail = "the managed fragment was put back and Unbound verifies"
		return e.finish(o, OutRolledBack, "the removal was undone because: "+strings.Join(why, "; ")+". The managed fragment is back and Unbound verifies.")
	}
	return e.finish(o, OutFailed, "the removal failed ("+strings.Join(why, "; ")+") and putting the fragment back did not fully succeed ("+ro.Detail+"). "+verifiedText(ro.VerifiedAfter)+" Operator attention is needed")
}

// ---- uninstall ---------------------------------------------------------------------------------------------------------------------------

func (e Env) runUninstall(ctx context.Context, o *Op, rm []string) *Op {
	invBefore, why := e.before(ctx, o)
	if why != "" {
		return e.finish(o, OutRefused, why+"; nothing was removed")
	}
	want := map[string]Expect{}
	for _, n := range rm {
		want[n] = Expect{From: invBefore[n]}
	}
	resolvBefore, _ := os.ReadFile(e.fs("/etc/resolv.conf"))
	if err := e.setPhase(o, "uninstalling"); err != nil {
		return e.finish(o, OutRefused, "the operation record could not be written; nothing was removed: "+err.Error())
	}
	_, _ = e.run(ctx, "systemctl", "stop", "unbound")
	_, rerr := e.apt(ctx, append([]string{"remove", "-y", "--no-install-recommends"}, rm...)...)
	_ = e.setPhase(o, "removed")
	un := e.checkInventory(ctx, o, invBefore, want)
	if rerr != nil {
		if len(o.Inventory.Changes) == 0 {
			_, _ = e.run(ctx, "systemctl", "start", "unbound")
			return e.finish(o, OutFailed, "the packages could not be removed ("+rerr.Error()+"); the package inventory is unchanged. Unbound was started again. "+verifiedText(e.active(ctx)))
		}
		return e.finish(o, OutFailed, "the removal failed ("+rerr.Error()+") and the package inventory shows: "+renderChanges(o.Inventory.Changes)+". Operator attention is needed")
	}
	if len(un) > 0 {
		return e.finish(o, OutFailed, "the packages were removed, but the package inventory shows changes nobody approved: "+renderChanges(un)+". Operator attention is needed")
	}
	note := ""
	if after, _ := os.ReadFile(e.fs("/etc/resolv.conf")); string(after) != string(resolvBefore) {
		note = " /etc/resolv.conf changed during the removal (by another component); it was not touched by AdGuard Admin."
	}
	if err := e.archiveRecord("uninstalled"); err != nil {
		return e.finish(o, OutFailed, "the packages were removed but the installation record could not be archived: "+err.Error()+". Operator attention is needed")
	}
	kept := ""
	if len(o.Retained) > 0 {
		var ks []string
		for _, k := range o.Retained {
			ks = append(ks, k.Name+" "+k.Version)
		}
		kept = " Kept installed, as approved and unchanged in the inventory: " + strings.Join(ks, ", ") + "."
	}
	return e.finish(o, OutDone, "removed "+strings.Join(rm, ", ")+"; the package inventory shows no other change; a backup of the configuration is kept in the agent's state directory; no package was purged and no autoremove was run."+kept+note)
}

// mutating says whether an operation in this phase may already have changed the host.
func mutating(phase string) bool {
	switch phase {
	case "installing", "installed", "rolling_back", "removing", "removed", "uninstalling":
		return true
	}
	return false
}

// RecoverOps settles operations an earlier run of the agent left without an outcome. It reads the host and never repeats an action. For an
// operation that may have changed packages it compares the package inventory with the one recorded before.
func (e Env) RecoverOps(ctx context.Context) {
	ops, _ := e.Operations(1000)
	for _, o := range ops {
		if o.Terminal() {
			continue
		}
		op := o
		detail := "the agent restarted while this operation was running (phase " + o.Phase + "); it was not repeated. "
		if e.Verify != nil {
			v := e.Verify(ctx)
			detail += "Unbound " + map[bool]string{true: "verifies", false: "does not verify"}[v.Ready] + " now. "
		}
		out := OutAbandoned
		if mutating(o.Phase) {
			out = OutFailed
			if before, err := e.loadInventory(&op); err == nil {
				if after, err := e.inventory(ctx); err == nil {
					ch := diffInventory(before, after)
					op.Inventory = &InvReport{Changes: orEmpty(ch), Unexpected: []InvChange{}, Checked: true}
					detail += "Package changes since the start: " + map[bool]string{true: "none", false: renderChanges(ch)}[len(ch) == 0] + ". "
				}
			}
			detail += "Check the installed package versions and the configuration backup (" + o.Backup + ")."
		}
		e.finish(&op, out, strings.TrimSpace(detail))
	}
}
