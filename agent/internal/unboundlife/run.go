package unboundlife

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"adguard-admin/agent/internal/config"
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

func (e Env) finish(o *Op, outcome, detail string) *Op {
	o.Outcome, o.Detail, o.Phase = outcome, detail, "done"
	o.EndedAt = e.now().UTC().Format("2006-01-02T15:04:05Z")
	_ = e.saveOp(o)
	return o
}

func (e Env) setPhase(o *Op, ph string) { o.Phase = ph; _ = e.saveOp(o) }

// Run performs an approved operation. It is called once per accepted operation; a record that already has an outcome is never run again.
func (e Env) Run(ctx context.Context, id string) (*Op, error) {
	o, err := e.Operation(id)
	if err != nil {
		return nil, err
	}
	if o.Terminal() {
		return o, nil
	}
	switch o.Kind {
	case KindUpdate:
		return e.runUpdate(ctx, o), nil
	case KindRelease:
		return e.runRelease(o), nil
	case KindRemoveConfig:
		return e.runRemoveConfig(ctx, o), nil
	case KindUninstall:
		return e.runUninstall(ctx, o), nil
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
	dir := filepath.Join(e.StateDir, "archive")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	name := fmt.Sprintf("install-%s-%s.json", e.now().UTC().Format("20060102T150405Z"), reason)
	if err := config.WriteFileAtomic(filepath.Join(dir, name), b, 0o600); err != nil {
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
		dst := filepath.Join(dir, strings.TrimPrefix(f, "/"))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return "", err
		}
		if err := config.WriteFileAtomic(dst, b, 0o600); err != nil {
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
		return config.WriteFileAtomic(dst, b, 0o644)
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

func (e Env) runUpdate(ctx context.Context, o *Op) *Op {
	if e.Verify == nil {
		return e.finish(o, OutRefused, "the agent cannot verify Unbound; no package was changed")
	}
	dir, err := e.backup(o)
	if err != nil {
		return e.finish(o, OutFailed, "the configuration could not be copied first; no package was changed: "+err.Error())
	}
	e.setPhase(o, "backed_up")
	var specs []string
	for _, p := range o.Packages {
		specs = append(specs, p.Name+"="+p.To)
	}
	o.Phase = "installing"
	_ = e.saveOp(o)
	_, ierr := e.apt(ctx, append([]string{"install", "-y", "--only-upgrade", "--no-install-recommends"}, specs...)...)
	if ierr == nil {
		e.setPhase(o, "installed")
		if _, err := e.run(ctx, "unbound-checkconf"); err != nil {
			ierr = fmt.Errorf("the configuration check failed after the update: %w", err)
		} else if _, err := e.run(ctx, "systemctl", "restart", "unbound"); err != nil {
			ierr = fmt.Errorf("Unbound could not be restarted: %w", err)
		} else if v, ok := e.verifyWithin(ctx); !ok {
			ierr = fmt.Errorf("verification failed: %s", v.Detail)
		}
	}
	if ierr == nil {
		return e.finish(o, OutDone, "the Unbound packages were updated to the exact versions shown and verified")
	}
	// ---- rollback, honestly ----
	ro := &RollOut{}
	o.Rollback = ro
	e.setPhase(o, "rolling_back")
	var back []string
	for _, p := range o.Packages {
		if p.Rollback.Available {
			back = append(back, p.Name+"="+p.From)
		}
	}
	if len(back) > 0 {
		if _, err := e.apt(ctx, append([]string{"install", "-y", "--allow-downgrades", "--no-install-recommends"}, back...)...); err != nil {
			ro.Detail = "returning to the previous package versions failed: " + err.Error()
		} else {
			ro.PackagesRestored = len(back) == len(o.Packages)
		}
	}
	if err := e.restore(dir); err != nil {
		ro.Detail += " the configuration could not be put back: " + err.Error()
	} else {
		ro.ConfigRestored = true
	}
	_, _ = e.run(ctx, "systemctl", "restart", "unbound")
	_, ro.VerifiedAfter = e.verifyWithin(ctx)
	ro.Detail = strings.TrimSpace(ro.Detail)
	switch {
	case ro.PackagesRestored && ro.ConfigRestored && ro.VerifiedAfter:
		ro.Detail = "previous package versions installed again, configuration restored, Unbound verified"
		return e.finish(o, OutRolledBack, "the update failed ("+ierr.Error()+") and was rolled back; Unbound verifies on the previous versions")
	case len(back) == 0 && ro.ConfigRestored:
		ro.Detail = "no package rollback was available; the configuration was restored and the new package stays installed. " + verifiedText(ro.VerifiedAfter)
		return e.finish(o, OutConfigOnly, "the update failed ("+ierr.Error()+"); the new package stays installed because a package rollback was not available. "+verifiedText(ro.VerifiedAfter))
	}
	return e.finish(o, OutFailed, "the update failed ("+ierr.Error()+") and the rollback was incomplete: "+ro.Detail+" "+verifiedText(ro.VerifiedAfter)+" Operator attention is needed")
}

func verifiedText(ok bool) string {
	if ok {
		return "Unbound verifies now."
	}
	return "Unbound does not verify now."
}

func (e Env) runRemoveConfig(ctx context.Context, o *Op) *Op {
	frag := e.fs(unbound.Fragment)
	old, err := os.ReadFile(frag)
	if err != nil {
		return e.finish(o, OutFailed, "the managed fragment could not be read: "+err.Error())
	}
	if _, err := e.backup(o); err != nil {
		return e.finish(o, OutFailed, "the configuration could not be copied first: "+err.Error())
	}
	if err := os.Remove(frag); err != nil {
		return e.finish(o, OutFailed, "the fragment could not be removed: "+err.Error())
	}
	e.setPhase(o, "removed")
	back := func(why string) *Op {
		_ = config.WriteFileAtomic(frag, old, 0o644)
		_, _ = e.run(ctx, "systemctl", "reload", "unbound")
		_, ok := e.verifyWithin(ctx)
		o.Rollback = &RollOut{ConfigRestored: true, VerifiedAfter: ok, Detail: "the managed fragment was put back"}
		return e.finish(o, OutRolledBack, why+"; the managed fragment was put back. "+verifiedText(ok))
	}
	if _, err := e.run(ctx, "unbound-checkconf"); err != nil {
		return back("the configuration without the fragment does not check: " + err.Error())
	}
	if _, err := e.run(ctx, "systemctl", "reload-or-restart", "unbound"); err != nil {
		return back("Unbound could not be reloaded: " + err.Error())
	}
	if !e.active(ctx) {
		return back("Unbound is not active after the removal")
	}
	if err := e.archiveRecord("config-removed"); err != nil {
		return e.finish(o, OutFailed, "the fragment was removed but the record could not be archived: "+err.Error())
	}
	return e.finish(o, OutDone, "the managed fragment was removed and Unbound keeps running with its default configuration; it is no longer managed. Packages were not changed")
}

func (e Env) runUninstall(ctx context.Context, o *Op) *Op {
	rec, err := unbound.LoadRecord(e.StateDir)
	if err != nil || rec == nil {
		return e.finish(o, OutFailed, "the installation record is not readable")
	}
	if _, err := e.backup(o); err != nil {
		return e.finish(o, OutFailed, "the configuration could not be backed up; nothing was removed: "+err.Error())
	}
	e.setPhase(o, "backed_up")
	var rm []string
	for _, n := range rec.Installed {
		if IsFamily(n) && pkgNameRe.MatchString(n) {
			rm = append(rm, n)
		}
	}
	resolvBefore, _ := os.ReadFile(e.fs("/etc/resolv.conf"))
	_, _ = e.run(ctx, "systemctl", "stop", "unbound")
	if _, err := e.apt(ctx, append([]string{"remove", "-y", "--no-install-recommends"}, rm...)...); err != nil {
		_, _ = e.run(ctx, "systemctl", "start", "unbound")
		return e.finish(o, OutFailed, "the packages could not be removed: "+err.Error()+". Unbound was started again. "+verifiedText(e.active(ctx)))
	}
	e.setPhase(o, "removed")
	note := ""
	if after, _ := os.ReadFile(e.fs("/etc/resolv.conf")); string(after) != string(resolvBefore) {
		note = " /etc/resolv.conf changed during the removal (by another component); it was not touched by AdGuard Admin."
	}
	if err := e.archiveRecord("uninstalled"); err != nil {
		return e.finish(o, OutFailed, "the packages were removed but the record could not be archived: "+err.Error())
	}
	return e.finish(o, OutDone, "removed "+strings.Join(rm, ", ")+"; a backup of the configuration is kept in the agent's state directory; no package was purged and no autoremove was run."+note)
}

// RecoverOps settles operations an earlier run of the agent left without an outcome. It reads the host and never repeats an action.
func (e Env) RecoverOps(ctx context.Context) {
	for _, o := range e.Operations(50) {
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
		if o.Phase != "approved" {
			out = OutFailed
			detail += "Check the installed package versions and the configuration backup (" + o.Backup + ")."
		}
		e.finish(&op, out, strings.TrimSpace(detail))
	}
}
