//go:build c7real

package unboundlife

// Runs the REAL lifecycle code against the REAL apt-get and dpkg of the machine it is started on (a disposable one: it installs, updates, downgrades and
// removes packages). Not part of CI. Only systemctl is a shim (the sandbox has no systemd), so "Unbound verifies" is a closure here and is NOT evidence
// of anything about Unbound; what this exercises is the package-manager half: the real simulation output, the real downloads, the real dpkg states.
//
//	C7_REPO_DIR=<dir with repo> C7_BUILT=<built variants> C7_ORIG=<originals> go test -tags c7real -run TestRealHost -v ./internal/unboundlife/

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/roles/unbound"
)

func sh(t *testing.T, cmd string) string {
	t.Helper()
	out, err := exec.Command("bash", "-c", cmd).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", cmd, err, out)
	}
	return string(out)
}

func offer(t *testing.T, tags string, originals bool) {
	args := "repo " + os.Getenv("C7_REPO_DIR") + " " + os.Getenv("C7_ORIG") + " " + os.Getenv("C7_BUILT") + " " + tags
	if originals {
		args += " --originals"
	}
	sh(t, "python3 /home/claude/r1/docs/design/live-test/c7-life/c7_repo.py "+args)
	sh(t, "apt-get update -q >/dev/null 2>&1 || true")
}

func realEnv(t *testing.T) Env {
	state := t.TempDir()
	rec := &unbound.Record{Version: 1, Phase: unbound.PhaseReady, Installed: []string{"libevent-2.1-7t64", "libhiredis1.1.0", "libunbound8", "unbound", "unbound-anchor"}, Preexisting: []string{"libc6"}}
	must(t, rec.Save(state))
	return Env{Root: "/", R: execx.Real{}, StateDir: state, SpecEnabled: func() bool { return false }, Window: 2 * time.Second, Poll: 200 * time.Millisecond,
		Verify: func(ctx context.Context) Verification { return Verification{Ready: true, Detail: "shim: not evidence"} }}
}

func show(t *testing.T, label string, v any) {
	b, _ := json.MarshalIndent(v, "", " ")
	t.Logf("%s:\n%s", label, b)
}

func run1(t *testing.T, env Env, kind, id string, mut func(*Request)) *Op {
	pv, err := env.Preview(context.Background(), kind)
	must(t, err)
	if !pv.Allowed {
		show(t, id+" refused", pv.Refusals)
		return &Op{Outcome: "preview_refused", Detail: strings.Join(pv.Refusals, "; ")}
	}
	r := Request{OperationID: id, Kind: kind, PreviewHash: pv.Hash, ApprovedBy: "real", Confirm: pv.Confirm}
	if mut != nil {
		mut(&r)
	}
	op, _, err := env.Begin(context.Background(), r)
	must(t, err)
	op, err = env.Run(context.Background(), op.ID)
	must(t, err)
	show(t, id, map[string]any{"outcome": op.Outcome, "detail": op.Detail, "rollback": op.Rollback, "inventory": op.Inventory, "revalidation": func() string {
		if op.Rollback != nil {
			return op.Rollback.Revalidated
		}
		return ""
	}()})
	return op
}

func TestRealHost(t *testing.T) {
	if os.Getenv("C7_REPO_DIR") == "" {
		t.Skip("needs C7_REPO_DIR, C7_BUILT, C7_ORIG")
	}
	shim := t.TempDir()
	must(t, os.WriteFile(filepath.Join(shim, "systemctl"), []byte("#!/bin/sh\ncase \"$1\" in is-active) echo active;; is-enabled) echo enabled;; esac\nexit 0\n"), 0o755))
	t.Setenv("PATH", shim+":"+os.Getenv("PATH"))
	must(t, os.WriteFile("/etc/apt/sources.list.d/c7-local.list", []byte("deb [trusted=yes] file:"+os.Getenv("C7_REPO_DIR")+" ./\n"), 0o644))
	sh(t, "dpkg -i "+os.Getenv("C7_ORIG")+"/*.deb >/dev/null 2>&1") // a known clean start
	env := realEnv(t)
	orig, _ := env.inventory(context.Background())
	show(t, "start inventory (family)", map[string]string{"unbound": orig["unbound"], "unbound-anchor": orig["unbound-anchor"], "libunbound8:amd64": orig["libunbound8:amd64"]})

	// 1. update to +c7.1, the previous version retained in the local repository
	offer(t, "1", true)
	op := run1(t, env, KindUpdate, "real-update-001", nil)
	if op.Outcome != OutDone {
		t.Fatalf("update: %s %s", op.Outcome, op.Detail)
	}
	// 2. a real failing postinst: real dpkg leaves the package half-configured; the rollback must restore the clean inventory
	offer(t, "1,2", true)
	before, _ := env.inventory(context.Background())
	op = run1(t, env, KindUpdate, "real-fail-0001", nil)
	after, _ := env.inventory(context.Background())
	if op.Outcome != OutRolledBack || len(diffInventory(before, after)) != 0 {
		t.Fatalf("failing update: %s %s; diff %v", op.Outcome, op.Detail, diffInventory(before, after))
	}
	// 3. the unexpected dependency is a real, installable package, and the plan is refused
	offer(t, "3", true)
	op = run1(t, env, KindUpdate, "real-extra-0001", nil)
	if op.Outcome != "preview_refused" || !strings.Contains(op.Detail, "c7-extra-package") {
		t.Fatalf("extra: %s %s", op.Outcome, op.Detail)
	}

	// 4. no previous package anywhere: the installed +c7.0 is offered by no archive, then a failing candidate
	repair := func() {
		sh(t, "dpkg -i "+os.Getenv("C7_ORIG")+"/*.deb >/dev/null 2>&1")
		now, _ := env.inventory(context.Background())
		if d := diffInventory(orig, now); len(d) != 0 {
			t.Fatalf("the fixture was not repaired: %v", d)
		}
	}
	repair()
	sh(t, "dpkg -i "+os.Getenv("C7_BUILT")+"/0/*.deb >/dev/null 2>&1")
	offer(t, "2", false)
	if out, err := exec.Command("bash", "-c", "cd $(mktemp -d) && apt-get download unbound=1.19.2-1ubuntu3.12+c7.0").CombinedOutput(); err == nil {
		t.Fatalf("the installed version is still downloadable, so the 'no previous package' case is not real: %s", out)
	}
	pv, _ := env.Preview(context.Background(), KindUpdate)
	for _, p := range pv.Packages {
		if p.Rollback.Available {
			t.Fatalf("%s says its previous version is available: %+v", p.Name, p)
		}
	}
	before = mustInv(t, env)
	op = run1(t, env, KindUpdate, "real-norollback1", nil)
	after = mustInv(t, env)
	if op.Outcome == OutRolledBack || op.Outcome == OutDone {
		t.Fatalf("no previous package existed but the outcome is %s", op.Outcome)
	}
	show(t, "inventory after the no-rollback failure", diffInventory(before, after))
	repair()
	// 5. uninstall: really removes exactly the recorded packages
	offer(t, "-", true)
	before = mustInv(t, env)
	op = run1(t, env, KindUninstall, "real-uninstall-1", func(r *Request) { r.Confirm = "uninstall unbound" })
	after = mustInv(t, env)
	if op.Outcome != OutDone {
		t.Fatalf("uninstall: %s %s", op.Outcome, op.Detail)
	}
	show(t, "uninstall changes", diffInventory(before, after))
}

func mustInv(t *testing.T, env Env) Inventory {
	inv, err := env.inventory(context.Background())
	must(t, err)
	return inv
}
