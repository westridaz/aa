package unboundlife

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"adguard-admin/agent/internal/roles/unbound"
)

// The installation record of the second live run: Unbound pulled in two dependencies that are not Unbound packages, and a package that was on the host before.
func depsHost(t *testing.T) (*host, Env) {
	h, env := newHost(t)
	h.installed["libunbound8"] = "1.19.2-1ubuntu3.3"
	h.installed["libevent-2.1-7t64"] = "2.1.12-stable-9ubuntu2"
	h.installed["libhiredis1.1.0"] = "1.2.0-6ubuntu3"
	rec, _ := unbound.LoadRecord(env.StateDir)
	rec.Installed = []string{"libevent-2.1-7t64", "libhiredis1.1.0", "libunbound8", "unbound", "unbound-anchor"}
	rec.Preexisting = []string{"dns-root-data"}
	must(t, rec.Save(env.StateDir))
	return h, env
}

func names(r []Retained) string {
	var s []string
	for _, x := range r {
		s = append(s, x.Name+"="+x.Version)
	}
	return strings.Join(s, ",")
}

func TestUninstallWithRecordedDependenciesRemovesOnlyTheInstalledFamilyPackagesAndListsWhatStays(t *testing.T) {
	h, env := depsHost(t)
	pv, err := env.Preview(context.Background(), KindUninstall)
	must(t, err)
	if !pv.Allowed {
		t.Fatalf("an installation that brought dependencies must be uninstallable: %v", pv.Refusals)
	}
	if got := strings.Join(pv.Remove, ","); got != "libunbound8,unbound,unbound-anchor" {
		t.Fatalf("remove list %q", got)
	}
	if got := names(pv.Retained); got != "dns-root-data=2024071801~ubuntu0.24.04.1,libevent-2.1-7t64=2.1.12-stable-9ubuntu2,libhiredis1.1.0=1.2.0-6ubuntu3" {
		t.Fatalf("retained list %q", got)
	}
	if !strings.Contains(strings.Join(pv.Steps, " | "), "leave installed: dns-root-data, libevent-2.1-7t64, libhiredis1.1.0") {
		t.Fatalf("the steps do not say what stays: %v", pv.Steps)
	}
	before := policyFiles(t, h.root)
	op, _, err := request(t, env, KindUninstall, "op-deps-0001", nil)
	must(t, err)
	op, _ = env.Run(context.Background(), op.ID)
	if op.Outcome != OutDone {
		t.Fatalf("%s: %s", op.Outcome, op.Detail)
	}
	for _, gone := range []string{"unbound", "unbound-anchor", "libunbound8"} {
		if _, ok := h.installed[gone]; ok {
			t.Fatalf("%s is still installed", gone)
		}
	}
	for _, kept := range []string{"libevent-2.1-7t64", "libhiredis1.1.0", "dns-root-data", "libc6", "openssh-server", "adguard-helper"} {
		if _, ok := h.installed[kept]; !ok {
			t.Fatalf("%s was removed", kept)
		}
	}
	if len(op.Retained) != 3 || !strings.Contains(op.Detail, "Kept installed") || !strings.Contains(op.Detail, "libevent-2.1-7t64 2.1.12-stable-9ubuntu2") {
		t.Fatalf("the operation evidence does not list what stayed: %+v", op)
	}
	if op.Inventory == nil || !op.Inventory.Checked || len(op.Inventory.Unexpected) != 0 || len(op.Inventory.Changes) != 3 {
		t.Fatalf("the inventory afterwards: %+v", op.Inventory)
	}
	for _, c := range h.calls {
		if strings.Contains(c, "remove -y") && (strings.Contains(c, "libevent") || strings.Contains(c, "libhiredis") || strings.Contains(c, "dns-root-data")) {
			t.Fatalf("the removal command names a package that must stay: %s", c)
		}
	}
	if bad := h.forbidden(); len(bad) > 0 {
		t.Fatal(bad)
	}
	if policyFiles(t, h.root) != before {
		t.Fatal("resolver or policy files changed")
	}
	if _, err := os.Stat(filepath.Join(op.Backup, "etc/unbound/unbound.conf")); err != nil {
		t.Fatal("no backup of the configuration")
	}
	if rec, _ := unbound.LoadRecord(env.StateDir); rec != nil {
		t.Fatal("the record was not archived")
	}
}

func TestUninstallRefusesMalformedRecordedNamesWhateverTheyAre(t *testing.T) {
	for _, bad := range []string{"unbound;reboot", "Unbound", "-o", "libevent 2", "../etc", "unbound\nrm", ""} {
		for _, where := range []string{"installed", "preexisting"} {
			_, env := depsHost(t)
			rec, _ := unbound.LoadRecord(env.StateDir)
			if where == "installed" {
				rec.Installed = append(rec.Installed, bad)
			} else {
				rec.Preexisting = append(rec.Preexisting, bad)
			}
			must(t, rec.Save(env.StateDir))
			pv, _ := env.Preview(context.Background(), KindUninstall)
			if pv.Allowed || !strings.Contains(strings.Join(pv.Refusals, " "), "not a valid package name") {
				t.Fatalf("%q in %s: %+v", bad, where, pv.Refusals)
			}
		}
	}
}

func TestUninstallNeverRemovesAPreexistingPackageEvenWhenTheRecordNamesItAsInstalled(t *testing.T) {
	h, env := depsHost(t)
	rec, _ := unbound.LoadRecord(env.StateDir)
	rec.Installed = append(rec.Installed, "dns-root-data") // a family name, also recorded as pre-existing
	must(t, rec.Save(env.StateDir))
	pv, _ := env.Preview(context.Background(), KindUninstall)
	if !pv.Allowed || strings.Contains(strings.Join(pv.Remove, ","), "dns-root-data") {
		t.Fatalf("%+v", pv)
	}
	op, _, _ := request(t, env, KindUninstall, "op-deps-0002", nil)
	op, _ = env.Run(context.Background(), op.ID)
	if _, ok := h.installed["dns-root-data"]; !ok || op.Outcome != OutDone {
		t.Fatalf("%+v", op)
	}
}

func TestUninstallRefusesAHeldPackageAndAnUncleanOne(t *testing.T) {
	h, env := depsHost(t)
	h.held = []string{"unbound"}
	pv, _ := env.Preview(context.Background(), KindUninstall)
	if pv.Allowed || !strings.Contains(strings.Join(pv.Refusals, " "), "unbound is on hold") {
		t.Fatalf("%+v", pv.Refusals)
	}
	h.held = nil
	h.states = map[string]string{"libunbound8": "iF "}
	pv, _ = env.Preview(context.Background(), KindUninstall)
	if pv.Allowed || !strings.Contains(strings.Join(pv.Refusals, " "), "not cleanly installed") {
		t.Fatalf("%+v", pv.Refusals)
	}
}

func TestUninstallStillNeedsAnExactSimulationEvenWithDependenciesInTheRecord(t *testing.T) {
	h, env := depsHost(t)
	h.simExtra = []string{"Remv libevent-2.1-7t64 [2.1.12-stable-9ubuntu2]"}
	pv, _ := env.Preview(context.Background(), KindUninstall)
	if pv.Allowed || !strings.Contains(strings.Join(pv.Refusals, " "), "would also remove") {
		t.Fatalf("the simulation would remove a retained dependency and must be refused: %+v", pv.Refusals)
	}
}

func TestUninstallIsRevalidatedAndStaleWhenTheRetainedSetChangesAfterApproval(t *testing.T) {
	h, env := depsHost(t)
	op, _, err := request(t, env, KindUninstall, "op-deps-0003", nil)
	must(t, err)
	h.installed["libhiredis1.1.0"] = "1.2.0-7" // a retained package changed between the approval and the start
	op, _ = env.Run(context.Background(), op.ID)
	if op.Outcome != OutStale || h.ran("remove -y") {
		t.Fatalf("%+v", op)
	}
}

func TestUninstallFailsWhenARetainedDependencyIsRemovedByTheTransaction(t *testing.T) {
	h, env := depsHost(t)
	op, _, err := request(t, env, KindUninstall, "op-deps-0004", nil)
	must(t, err)
	h.sideEffect = func(h *host) { delete(h.installed, "libevent-2.1-7t64") }
	op, _ = env.Run(context.Background(), op.ID)
	if op.Outcome != OutFailed || !strings.Contains(op.Detail, "libevent-2.1-7t64") || op.Inventory == nil || len(op.Inventory.Unexpected) != 1 {
		t.Fatalf("%+v", op)
	}
}
