package unboundlife

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"adguard-admin/agent/internal/roles/unbound"
)

const fragPath = "etc/unbound/unbound.conf.d/90-adguard-admin.conf"

// ---- finding 1: a rollback is never reported as successful when it was not ------------------------------------------------------------

// breakRestore makes the fragment impossible to write back: after the removal a directory sits where the file belongs.
type breakRestore struct {
	*host
	n    int
	hook func()
}

func (b *breakRestore) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	if name == "systemctl" && args[0] == "restart" {
		b.n++
		if b.n == 1 {
			b.hook()
			b.host.active = false
			return nil, []byte("failed"), errors.New("exit 1")
		}
	}
	return b.host.Run(ctx, name, args...)
}

func TestRemoveConfigNeverReportsRollbackWhenRestoringTheFragmentFails(t *testing.T) {
	h, env := newHost(t)
	op, _, err := request(t, env, KindRemoveConfig, "op-rb-fail-01", nil)
	must(t, err)
	env.R = &breakRestore{host: h, hook: func() { must(t, os.MkdirAll(filepath.Join(h.root, fragPath), 0o755)) }}
	op, _ = env.Run(context.Background(), op.ID)
	if op.Outcome != OutFailed || op.Rollback == nil || op.Rollback.ConfigRestored {
		t.Fatalf("%+v %+v", op, op.Rollback)
	}
	if !strings.Contains(op.Detail, "Operator attention") {
		t.Fatal(op.Detail)
	}
}

func TestRemoveConfigNeverReportsRollbackWhenTheRestoredUnboundDoesNotVerify(t *testing.T) {
	h, env := newHost(t)
	op, _, err := request(t, env, KindRemoveConfig, "op-rb-fail-02", nil)
	must(t, err)
	env.R = &breakRestore{host: h, hook: func() {}}
	h.failVerify = func(*host) bool { return true }
	op, _ = env.Run(context.Background(), op.ID)
	if op.Outcome != OutFailed || op.Rollback == nil || op.Rollback.VerifiedAfter || !op.Rollback.ConfigRestored {
		t.Fatalf("%+v %+v", op, op.Rollback)
	}
}

func TestRemoveConfigNeverReportsRollbackWhenTheRestartAfterRestoreFails(t *testing.T) {
	h, env := newHost(t)
	op, _, err := request(t, env, KindRemoveConfig, "op-rb-fail-03", nil)
	must(t, err)
	env.R = &alwaysFailRestart{host: h}
	op, _ = env.Run(context.Background(), op.ID)
	if op.Outcome != OutFailed || !strings.Contains(op.Detail, "could not be restarted after the fragment was put back") {
		t.Fatalf("%+v", op)
	}
}

type alwaysFailRestart struct{ *host }

func (a *alwaysFailRestart) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	if name == "systemctl" && args[0] == "restart" {
		a.host.calls = append(a.host.calls, "systemctl restart")
		a.host.active = false
		return nil, []byte("failed"), errors.New("exit 1")
	}
	return a.host.Run(ctx, name, args...)
}

// ---- finding 2: the effective configuration before and after -----------------------------------------------------------------------------

func TestRemoveConfigRefusesWhenTheConfigurationWithoutTheFragmentListensExternally(t *testing.T) {
	h, env := newHost(t)
	h.stagedIfaces = []string{"0.0.0.0"}
	pv, err := env.Preview(context.Background(), KindRemoveConfig)
	must(t, err)
	if pv.Allowed || !strings.Contains(strings.Join(pv.Refusals, " "), "non-loopback") {
		t.Fatalf("%+v", pv)
	}
	if _, _, err := env.Begin(context.Background(), Request{OperationID: "op-ext-listen1", Kind: KindRemoveConfig, PreviewHash: pv.Hash, ApprovedBy: "a"}); !errors.Is(err, ErrRefused) {
		t.Fatalf("%v", err)
	}
}

func TestRemoveConfigRefusesWhenTheRemainingConfigurationDoesNotValidate(t *testing.T) {
	h, env := newHost(t)
	h.stagedInvalid = true
	pv, _ := env.Preview(context.Background(), KindRemoveConfig)
	if pv.Allowed {
		t.Fatalf("%+v", pv)
	}
}

func TestRemoveConfigRefusesPortConflict(t *testing.T) {
	h, env := newHost(t)
	h.stagedPort = 53
	h.ss += "tcp LISTEN 0 4096 0.0.0.0:53 0.0.0.0:* users:((\"adguardhome\",pid=9,fd=7))\n"
	pv, _ := env.Preview(context.Background(), KindRemoveConfig)
	if pv.Allowed || !strings.Contains(strings.Join(pv.Refusals, " "), "53") {
		t.Fatalf("%+v", pv)
	}
}

func TestRemoveConfigRefusesWhenTheLiveListenersAreNotLoopbackAfterwards(t *testing.T) {
	h, env := newHost(t)
	op, _, err := request(t, env, KindRemoveConfig, "op-ext-after-1", nil)
	must(t, err)
	env.R = &breakRestore{host: h, hook: func() {}}
	// the restart "works" in the second call; make the live view external after the removal
	h.ifaces = []string{"0.0.0.0"}
	op, _ = env.Run(context.Background(), op.ID)
	if op.Outcome == OutDone {
		t.Fatalf("%+v", op)
	}
	if _, err := os.Stat(filepath.Join(h.root, fragPath)); err != nil {
		t.Fatal("the fragment must be back when the result is unsafe")
	}
}

func TestEndingActionsRefuseWhileUnboundListensOnTheDoTPort(t *testing.T) {
	h, env := newHost(t)
	h.ss += "tcp LISTEN 0 256 127.0.0.1:8535 0.0.0.0:* users:((\"unbound\",pid=1,fd=9))\n"
	for _, k := range []string{KindRemoveConfig, KindUninstall} {
		pv, _ := env.Preview(context.Background(), k)
		if pv.Allowed || !strings.Contains(strings.Join(pv.Refusals, " "), "8535") {
			t.Fatalf("%s %+v", k, pv)
		}
	}
}

// ---- finding 4: package plans ------------------------------------------------------------------------------------------------------------

func TestUpdateRefusesAnUnexpectedExtraInstallation(t *testing.T) {
	h, env := newHost(t)
	h.simExtra = []string{"Inst libevent-2.1-7 (2.1.12 Ubuntu:24.04/noble [amd64])"}
	pv, _ := env.Preview(context.Background(), KindUpdate)
	if pv.Allowed || !strings.Contains(strings.Join(pv.Refusals, " "), "libevent") {
		t.Fatalf("%+v", pv)
	}
}

func TestUpdateRefusesAnUnexpectedRemovalAndAPurge(t *testing.T) {
	for _, line := range []string{"Remv openssh-server [1:9.6p1-3ubuntu13.5]", "Purg adguard-helper [1.0]"} {
		h, env := newHost(t)
		h.simExtra = []string{line}
		pv, _ := env.Preview(context.Background(), KindUpdate)
		if pv.Allowed {
			t.Fatalf("%s: %+v", line, pv)
		}
	}
}

func TestUpdateRefusesAnUnparsableSimulation(t *testing.T) {
	h, env := newHost(t)
	h.simExtra = []string{"Inst ??? [[["}
	if pv, _ := env.Preview(context.Background(), KindUpdate); pv.Allowed {
		t.Fatalf("%+v", pv)
	}
}

func TestUninstallRefusesWhenTheSimulationRemovesAnythingElse(t *testing.T) {
	h, env := newHost(t)
	h.simExtra = []string{"Remv libc6 [2.39-0ubuntu8.3]"}
	if pv, _ := env.Preview(context.Background(), KindUninstall); pv.Allowed {
		t.Fatalf("%+v", pv)
	}
}

func TestUpdateFailsWhenTheInventoryShowsAnUnapprovedChange(t *testing.T) {
	h, env := newHost(t)
	op, _, err := request(t, env, KindUpdate, "op-inv-extra-1", nil)
	must(t, err)
	h.sideEffect = func(h *host) { h.installed["libevent-2.1-7"] = "2.1.12" }
	op, _ = env.Run(context.Background(), op.ID)
	if op.Outcome != OutFailed || op.Inventory == nil || len(op.Inventory.Unexpected) == 0 || !strings.Contains(op.Detail, "libevent-2.1-7") {
		t.Fatalf("%+v %+v", op, op.Inventory)
	}
}

func TestUninstallFailsWhenTheInventoryShowsAnUnapprovedRemoval(t *testing.T) {
	h, env := newHost(t)
	rec, _ := unbound.LoadRecord(env.StateDir)
	rec.Installed = []string{"unbound", "unbound-anchor"}
	must(t, rec.Save(env.StateDir))
	op, _, err := request(t, env, KindUninstall, "op-inv-rem-0001", func(r *Request) { r.Confirm = "uninstall unbound" })
	must(t, err)
	h.sideEffect = func(h *host) { delete(h.installed, "libc6") }
	op, _ = env.Run(context.Background(), op.ID)
	if op.Outcome != OutFailed || !strings.Contains(op.Detail, "libc6") {
		t.Fatalf("%+v", op)
	}
}

func TestTheDowngradeIsRevalidatedAndRefusedWhenTheHostChangedUnderneath(t *testing.T) {
	h, env := newHost(t)
	h.failUpdate = true
	op, _, err := request(t, env, KindUpdate, "op-revalid-001", nil)
	must(t, err)
	// the failed update left something else changed too: the downgrade simulation now wants to remove a package
	h.sideEffect = nil
	h.simExtra = []string{"Remv openssh-server [1:9.6p1-3ubuntu13.5]"}
	// the simulation at the start of Run must still be clean, so the extra line only appears after the install
	env.R = &lateExtra{host: h}
	op, _ = env.Run(context.Background(), op.ID)
	if op.Outcome != OutFailed || op.Rollback == nil || !strings.HasPrefix(op.Rollback.Revalidated, "refused") {
		t.Fatalf("%+v %+v", op, op.Rollback)
	}
	if h.installed["unbound"] == "1.19.2-1ubuntu3.3" {
		t.Fatal("a downgrade ran although its plan was refused")
	}
}

// lateExtra adds the extra simulation line only once an install has really run.
type lateExtra struct{ *host }

func (l *lateExtra) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	if name == "env" && l.host.installed["unbound"] == "1.19.2-1ubuntu3.12" {
		l.host.simExtra = []string{"Remv openssh-server [1:9.6p1-3ubuntu13.5]"}
	} else {
		l.host.simExtra = nil
	}
	return l.host.Run(ctx, name, args...)
}

func TestAnUpdateWhosePreviousPackageCannotBeFetchedDoesNotStart(t *testing.T) {
	h, env := newHost(t)
	op, _, err := request(t, env, KindUpdate, "op-nofetch-001", nil)
	must(t, err)
	h.downloadFails = true
	op, _ = env.Run(context.Background(), op.ID)
	if op.Outcome != OutRefused || h.installed["unbound"] != "1.19.2-1ubuntu3.3" {
		t.Fatalf("%+v", op)
	}
}

func TestAStalePlanDoesNotRun(t *testing.T) {
	h, env := newHost(t)
	op, _, err := request(t, env, KindUpdate, "op-stale-00001", nil)
	must(t, err)
	h.candidate["unbound"] = "1.19.2-1ubuntu3.13"
	h.archive["unbound"] = append(h.archive["unbound"], "1.19.2-1ubuntu3.13")
	op, _ = env.Run(context.Background(), op.ID)
	if op.Outcome != OutStale || h.installed["unbound"] != "1.19.2-1ubuntu3.3" {
		t.Fatalf("%+v", op)
	}
}

// ---- finding 6: durable records ----------------------------------------------------------------------------------------------------------

func TestNothingStartsWhenTheRecordCannotBeWritten(t *testing.T) {
	h, env := newHost(t)
	pv, _ := env.Preview(context.Background(), KindUpdate)
	must(t, os.MkdirAll(env.StateDir, 0o700))
	must(t, os.WriteFile(filepath.Join(env.StateDir, "lifeops"), []byte("not a directory"), 0o600))
	_, _, err := env.Begin(context.Background(), Request{OperationID: "op-norec-00001", Kind: KindUpdate, PreviewHash: pv.Hash, ApprovedBy: "a"})
	if err == nil {
		t.Fatal("an operation started without a record")
	}
	if h.ran("install -y") {
		t.Fatal("a package command ran")
	}
}

func TestRecordsAreWrittenDurablyAndReadBack(t *testing.T) {
	_, env := newHost(t)
	path := filepath.Join(t.TempDir(), "r.json")
	must(t, writeDurable(path, []byte("{}")))
	if b, _ := os.ReadFile(path); string(b) != "{}" {
		t.Fatal(string(b))
	}
	ents, _ := os.ReadDir(filepath.Dir(path))
	if len(ents) != 1 {
		t.Fatalf("a temporary file was left behind: %v", ents)
	}
	_ = env
}

func TestOperationsAreListedNewestFirstAndUnreadableOnesAreReported(t *testing.T) {
	_, env := newHost(t)
	for i, id := range []string{"op-zzzz-00001", "op-aaaa-00002"} {
		must(t, env.saveOp(&Op{ID: id, Kind: KindRelease, StartedAt: []string{"2026-12-20T10:00:00Z", "2026-12-20T11:00:00Z"}[i]}))
	}
	must(t, os.WriteFile(filepath.Join(env.opsDir(), "op-broken-0003.json"), []byte("{not json"), 0o600))
	ops, bad := env.Operations(10)
	if len(ops) != 2 || ops[0].ID != "op-aaaa-00002" || len(bad) != 1 {
		t.Fatalf("%+v %v", ops, bad)
	}
}

func TestRecoveryReportsPackageChangesAndNeverRepeatsTheAction(t *testing.T) {
	h, env := newHost(t)
	op, _, err := request(t, env, KindUpdate, "op-recover-001", nil)
	must(t, err)
	inv, _ := env.inventory(context.Background())
	must(t, env.saveInventory(op, inv))
	op.Phase = "installing"
	must(t, env.saveOp(op))
	h.installed["unbound"] = "1.19.2-1ubuntu3.12"
	n := len(h.calls)
	env.RecoverOps(context.Background())
	got, _ := env.Operation(op.ID)
	if got.Outcome != OutFailed || !strings.Contains(got.Detail, "unbound") || got.Inventory == nil || len(got.Inventory.Changes) == 0 {
		t.Fatalf("%+v", got)
	}
	for _, c := range h.calls[n:] {
		if strings.Contains(c, "install") || strings.Contains(c, "remove") {
			t.Fatalf("recovery ran %s", c)
		}
	}
}
