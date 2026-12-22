package unboundadopt

// C8-R2: an approved mutation is decoupled from the HTTP client that carried it (run 50691442463: the manager's 300 s read timeout cancelled the
// verification and the rollback could not reload). The fakes below honour the context like the real runner, discovery and DNS client do; the
// shared harness fakes ignore it, which is why this was not seen before.

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/roles/unbound"
	"adguard-admin/agent/internal/unbounddisc"
)

type ctxRunner struct{ inner execx.Runner }

func (c ctxRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err // exec.CommandContext refuses to start a program on a cancelled context
	}
	return c.inner.Run(ctx, name, args...)
}

func (c ctxRunner) RunInput(ctx context.Context, in []byte, name string, args ...string) ([]byte, []byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	return c.inner.RunInput(ctx, in, name, args...)
}
func (c ctxRunner) LookPath(n string) (string, error) { return c.inner.LookPath(n) }

// honourContext makes the harness's runner, discovery and DNS fakes fail on a done context, and calls onSleep at every pause.
func honourContext(h *harness, onSleep func(n int)) {
	if onSleep == nil {
		onSleep = func(int) {}
	}
	h.env.R = ctxRunner{h.fake}
	d, q := h.env.Discover, h.env.Query
	h.env.Discover = func(ctx context.Context) unbounddisc.Observation {
		if ctx.Err() != nil {
			return unbounddisc.Observation{}
		}
		return d(ctx)
	}
	h.env.Query = func(ctx context.Context, n, a, name string, x bool) (unbound.Reply, error) {
		if err := ctx.Err(); err != nil {
			return unbound.Reply{}, err
		}
		return q(ctx, n, a, name, x)
	}
	n := 0
	h.env.Sleep = func(time.Duration) { n++; onSleep(n) }
}

func disconnectAfter(h *harness, polls int) context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	honourContext(h, func(n int) {
		if n == polls {
			cancel()
		}
	})
	return ctx
}

func opts() map[string]string {
	return map[string]string{"msg-cache-size": "64m", "hide-version": "yes"}
}

func approved(t *testing.T, h *harness, attempt string) Request {
	req := h.approve(t, h.fragReq(opts()))
	req.AttemptID = attempt
	return req
}

func fragmentExists(h *harness) bool {
	_, err := os.Stat(h.real(FragmentPath))
	return err == nil
}

func TestADisconnectedClientDoesNotCancelAHealthyAdoption(t *testing.T) {
	h := newHarness(t)
	req := approved(t, h, "attempt-1")
	ctx := disconnectAfter(h, 1)
	res, err := h.env.Apply(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if res.State != StateFragment || len(res.Problems) != 0 || !fragmentExists(h) || h.reloads != 1 {
		t.Fatalf("a healthy adoption must complete after the client went away: %+v reloads %d", res, h.reloads)
	}
	st := h.env.Status(context.Background())
	if st.Record == nil || st.Record.State != StateFragment || st.Record.AttemptID != "attempt-1" || st.Record.PreviewHash != req.PreviewHash {
		t.Fatalf("the terminal record is missing or not bound to this attempt: %+v", st.Record)
	}
}

func TestADisconnectedClientStillGetsAVerifiedRollbackWhenVerificationReallyFails(t *testing.T) {
	h := newHarness(t)
	h.badAnswer = true // a signed name stops validating with the fragment: a genuine verification failure
	req := approved(t, h, "attempt-1")
	ctx := disconnectAfter(h, 1)
	res, err := h.env.Apply(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if res.State != StateRecovered || !res.RolledBack || fragmentExists(h) || h.reloads != 2 {
		t.Fatalf("the rollback must complete and reload after the fragment was removed: %+v reloads %d fragment %v", res, h.reloads, fragmentExists(h))
	}
	if !strings.Contains(strings.Join(res.Problems, ";"), "rcode") {
		t.Fatalf("the real verification failure must be reported: %v", res.Problems)
	}
	st := h.env.Status(context.Background())
	last := st.Record.History[len(st.Record.History)-1]
	if st.State != StateRecovered || st.Record.AttemptID != "attempt-1" || last.Result != "rolled_back" || !strings.Contains(last.Detail, "rcode") {
		t.Fatalf("the terminal record must carry the outcome and the actual reason: %+v", st)
	}
}

func TestAnExpiredOperationDeadlineDoesNotPreventTheRollback(t *testing.T) {
	h := newHarness(t)
	// The budget is generous so that nothing before the verification can exhaust it on a slow runner (a 150 ms budget could expire during unbound-checkconf, which
	// made the outcome a plain rollback with one reload instead of the intended one). The expiry is then injected AT the verification stage: the first pause of the
	// verification polling lasts until the operation's whole budget has passed, so every later step meets a done context.
	const budget = 2 * time.Second
	h.env.OperationBudget = budget
	req := approved(t, h, "attempt-1")
	honourContext(h, nil)
	started := time.Now()
	atStage, expiredBefore := false, false
	h.env.Sleep = func(time.Duration) {
		if atStage {
			return
		}
		atStage = true
		elapsed := time.Since(started)
		expiredBefore = elapsed >= budget // the budget must still be alive when the verification stage is reached
		time.Sleep(budget - elapsed + 100*time.Millisecond)
	}
	res, err := h.env.Apply(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if !atStage || expiredBefore {
		t.Fatalf("the deadline must expire at the verification stage, not before it (stage reached %v, budget already spent %v): %+v", atStage, expiredBefore, res)
	}
	if res.State != StateRecovered || fragmentExists(h) || h.reloads != 2 {
		t.Fatalf("an exhausted verification deadline must not stop the restoration: %+v reloads %d", res, h.reloads)
	}
	if len(res.Problems) == 0 {
		t.Fatal("the failure reason was lost")
	}
}

func TestAFailedRollbackIsADurableDriftedRecordWithBothErrors(t *testing.T) {
	h := newHarness(t)
	h.badAnswer = true
	inner := h.fake.Handler
	reloads := 0
	h.fake.Handler = func(name string, args []string) execx.Result {
		if name == "systemctl" && len(args) > 0 && args[0] == "reload" {
			if reloads++; reloads == 2 {
				return execx.Result{Stderr: "Job for unbound.service failed\n", Err: errors.New("exit 1")}
			}
		}
		return inner(name, args)
	}
	req := approved(t, h, "attempt-1")
	res, err := h.env.Apply(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(res.Problems, " | ")
	if res.State != StateDrifted || res.RolledBack || !strings.Contains(all, "rcode") || !strings.Contains(all, "ROLLBACK FAILED") || !strings.Contains(all, "reload") {
		t.Fatalf("a failed rollback is drifted and keeps the verification AND the rollback error: %+v", res)
	}
	st := h.env.Status(context.Background())
	last := st.Record.History[len(st.Record.History)-1]
	if st.Record.State != StateDrifted || st.Record.AttemptID != "attempt-1" || last.Result != "rollback_failed" || !strings.Contains(last.Detail, "rcode") || !strings.Contains(last.Detail, "ROLLBACK FAILED") {
		t.Fatalf("the failed rollback must be durable in the record, with both errors: %+v", st.Record)
	}
}

func blockRecord(t *testing.T, h *harness) {
	t.Helper()
	// a directory where adopt.json must be written: every save fails, also when the tests run as root
	if err := os.MkdirAll(h.env.recordPath(), 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestATerminalRecordThatCannotBeSavedIsReportedNotIgnored(t *testing.T) {
	h := newHarness(t)
	h.badAnswer = true
	blockRecord(t, h)
	req := approved(t, h, "attempt-1")
	res, err := h.env.Apply(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if res.State != StateRecovered || !strings.Contains(strings.Join(res.Problems, " | "), "TERMINAL RECORD COULD NOT BE SAVED") {
		t.Fatalf("a rollback outcome that cannot be recorded must say so: %+v", res)
	}
}

func TestAnAdoptionThatCannotBeRecordedIsUndoneAndReportedAsAnError(t *testing.T) {
	h := newHarness(t)
	blockRecord(t, h)
	req := approved(t, h, "attempt-1")
	_, err := h.env.Apply(context.Background(), req)
	if err == nil || !strings.Contains(err.Error(), "could not be saved") || !strings.Contains(err.Error(), "undone") {
		t.Fatalf("an unrecordable adoption must fail loudly: %v", err)
	}
	if fragmentExists(h) || h.reloads != 2 {
		t.Fatalf("it must not stay in place unrecorded: fragment %v reloads %d", fragmentExists(h), h.reloads)
	}
}

func TestAnOlderRecordWithTheSamePreviewHashIsToldApartByTheAttemptID(t *testing.T) {
	h := newHarness(t)
	h.badAnswer = true
	first := approved(t, h, "attempt-1")
	if res, err := h.env.Apply(context.Background(), first); err != nil || res.State != StateRecovered {
		t.Fatalf("%+v %v", res, err)
	}
	if st := h.env.Status(context.Background()); st.Record.AttemptID != "attempt-1" {
		t.Fatalf("%+v", st.Record)
	}
	h.badAnswer = false
	second := approved(t, h, "attempt-2")
	if second.PreviewHash != first.PreviewHash {
		t.Skip("the preview hash differs between the attempts here; the attempt id is still what binds the record")
	}
	if res, err := h.env.Apply(context.Background(), second); err != nil || res.State != StateFragment {
		t.Fatalf("%+v %v", res, err)
	}
	st := h.env.Status(context.Background())
	if st.Record.AttemptID != "attempt-2" || st.Record.PreviewHash != first.PreviewHash {
		t.Fatalf("the same preview hash, a different attempt: %+v", st.Record)
	}
}
