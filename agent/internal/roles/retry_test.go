package roles

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"testing"
	"time"

	"adguard-admin/agent/internal/config"
)

// opRole counts what a real role would do to the host: every Converge that gets past the manager is
// "service operations" (a restart pair in the AdGuard Home case).
type opRole struct {
	name  string
	err   error
	calls int
	fp    string
}

func (o *opRole) Name() string { return o.name }
func (o *opRole) Decode(raw []byte) (any, error) {
	var v map[string]any
	return v, json.Unmarshal(raw, &v)
}
func (o *opRole) Converge(context.Context, any, string, Reporter) (Outcome, error) {
	o.calls++
	if o.err != nil {
		return Outcome{}, o.err
	}
	return Outcome{Version: "1", Enabled: true}, nil
}
func (o *opRole) Status(_ context.Context, _ any, c Common) (any, error) { return c, nil }
func (o *opRole) Fingerprint(context.Context, any) string                { return o.fp }

func heldMgr(t *testing.T, o *opRole) (*Manager, config.Dirs, *time.Time) {
	t.Helper()
	dirs := config.Dirs{Config: t.TempDir(), State: t.TempDir()}
	m := NewManager(dirs, log.New(io.Discard, "", 0), o)
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }
	if _, err := m.Put(o.name, []byte(`{"v":1}`)); err != nil {
		t.Fatal(err)
	}
	return m, dirs, &now
}

var errRewritten = Deterministic(ClassRewritten, "doh_policy", errors.New("AdGuardHome.yaml does not carry the DoH policy after the restart; the previous AdGuardHome.yaml was restored"))

func TestADeterministicFailureIsAttemptedOnceNotEveryTick(t *testing.T) {
	o := &opRole{name: "a", err: errRewritten, fp: "schema35"}
	m, _, _ := heldMgr(t, o)
	ctx := context.Background()
	for i := 0; i < 20; i++ { // twenty 30-second ticks
		m.ConvergeNow(ctx, "a")
	}
	if o.calls != 1 {
		t.Fatalf("a deterministic failure ran %d times; it must be held after the first", o.calls)
	}
	c := m.Common("a")
	if c.State != "error" || c.Retry == nil || !c.Retry.Blocked || c.Retry.Class != "config_rewritten" || c.Retry.Scope != "doh_policy" || c.Retry.Attempts != 1 {
		t.Fatalf("%+v %+v", c, c.Retry)
	}
	if c.Message == "" {
		t.Fatal("the reason must stay visible")
	}
}

func TestATransientFailureKeepsRetrying(t *testing.T) {
	o := &opRole{name: "a", err: errors.New("connection refused")}
	m, _, _ := heldMgr(t, o)
	for i := 0; i < 5; i++ {
		m.ConvergeNow(context.Background(), "a")
	}
	if o.calls != 5 || m.Common("a").Retry != nil {
		t.Fatalf("calls=%d retry=%v", o.calls, m.Common("a").Retry)
	}
}

func TestAHeldFailureIsRetriedWhenItsInputsChange(t *testing.T) {
	ctx := context.Background()
	t.Run("desired state", func(t *testing.T) {
		o := &opRole{name: "a", err: errRewritten, fp: "x"}
		m, _, _ := heldMgr(t, o)
		m.ConvergeNow(ctx, "a")
		m.ConvergeNow(ctx, "a")
		if _, err := m.Put("a", []byte(`{"v":2}`)); err != nil {
			t.Fatal(err)
		}
		m.ConvergeNow(ctx, "a")
		if o.calls != 2 {
			t.Fatalf("calls=%d", o.calls)
		}
		if got := m.Common("a").Retry; got == nil || got.Attempts != 1 {
			t.Fatalf("a new desired state starts a new count: %+v", got)
		}
	})
	t.Run("software or certificate fingerprint", func(t *testing.T) {
		o := &opRole{name: "a", err: errRewritten, fp: "schema35"}
		m, _, _ := heldMgr(t, o)
		m.ConvergeNow(ctx, "a")
		m.ConvergeNow(ctx, "a")
		o.fp = "schema36"
		m.ConvergeNow(ctx, "a")
		m.ConvergeNow(ctx, "a")
		if o.calls != 2 {
			t.Fatalf("calls=%d: a changed fingerprint is one retry, then held again", o.calls)
		}
		if got := m.Common("a").Retry; got.Attempts != 2 || got.Fingerprint != "schema36" {
			t.Fatalf("%+v", got)
		}
	})
	t.Run("success clears the hold", func(t *testing.T) {
		o := &opRole{name: "a", err: errRewritten, fp: "x"}
		m, _, _ := heldMgr(t, o)
		m.ConvergeNow(ctx, "a")
		o.err, o.fp = nil, "fixed"
		m.ConvergeNow(ctx, "a")
		if c := m.Common("a"); c.State != "ready" || c.Retry != nil || c.Message != "" {
			t.Fatalf("%+v", c)
		}
	})
}

func TestExplicitRetryAndTheSlowAutomaticReprobeEndTheHold(t *testing.T) {
	ctx := context.Background()
	o := &opRole{name: "a", err: errRewritten, fp: "x"}
	m, _, now := heldMgr(t, o)
	m.ConvergeNow(ctx, "a")
	m.ConvergeNow(ctx, "a")
	if o.calls != 1 {
		t.Fatal(o.calls)
	}
	if !m.Retry("a") || m.Retry("nope") {
		t.Fatal("Retry must know the role and only the role")
	}
	m.ConvergeNow(ctx, "a")
	m.ConvergeNow(ctx, "a")
	if o.calls != 2 {
		t.Fatalf("an explicit retry is exactly one attempt, got %d calls", o.calls)
	}
	if got := m.Common("a").Retry; got.ManualRetries != 1 || got.Attempts != 2 {
		t.Fatalf("%+v", got)
	}
	// No permanent lockout: after BlockedRecheck one automatic attempt is made.
	*now = now.Add(BlockedRecheck + time.Second)
	m.ConvergeNow(ctx, "a")
	m.ConvergeNow(ctx, "a")
	if o.calls != 3 {
		t.Fatalf("calls=%d", o.calls)
	}
	if next := parseTime(m.Common("a").Retry.NextAutoRetry); !next.After(*now) {
		t.Fatalf("the next automatic attempt must be in the future: %v", next)
	}
}

func TestResendingTheSameDesiredStateDoesNotEndTheHold(t *testing.T) {
	ctx := context.Background()
	o := &opRole{name: "a", err: errRewritten, fp: "x"}
	m, _, _ := heldMgr(t, o)
	m.ConvergeNow(ctx, "a")
	for i := 0; i < 5; i++ { // the control plane re-sends its desired state on every reconcile
		if _, err := m.Put("a", []byte(`{"v":1}`)); err != nil {
			t.Fatal(err)
		}
		m.ConvergeNow(ctx, "a")
	}
	if o.calls != 1 {
		t.Fatalf("calls=%d", o.calls)
	}
	if c := m.Common("a"); c.State != "error" || c.Retry == nil || c.Message == "" {
		t.Fatalf("the held failure was hidden by a re-send: %+v", c)
	}
}

func TestAHeldFailureSurvivesAnAgentRestart(t *testing.T) {
	ctx := context.Background()
	o := &opRole{name: "a", err: errRewritten, fp: "x"}
	m, dirs, now := heldMgr(t, o)
	m.ConvergeNow(ctx, "a")
	if raw, _ := os.ReadFile(filepath.Join(dirs.Status(), "a.json")); len(raw) == 0 {
		t.Fatal("status not persisted")
	}
	o2 := &opRole{name: "a", err: errRewritten, fp: "x"}
	m2 := NewManager(dirs, log.New(io.Discard, "", 0), o2)
	// Same (fixed) clock as the first manager: the hold's 15-minute re-probe is measured against it, so a
	// real clock here would make this test pass or fail depending on the day it runs.
	m2.now = func() time.Time { return *now }
	if err := m2.Load(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		m2.ConvergeNow(ctx, "a")
	}
	if o2.calls != 0 {
		t.Fatalf("a restarted agent re-ran a held failure %d times (a restart loop of the service it manages)", o2.calls)
	}
	if c := m2.Common("a"); c.Retry == nil || c.State != "error" {
		t.Fatalf("%+v", c)
	}
}

func TestADependantWaitsWithoutActingAndResumesWhenTheBlockClears(t *testing.T) {
	ctx := context.Background()
	dirs := config.Dirs{Config: t.TempDir(), State: t.TempDir()}
	up := &opRole{name: "up", err: errRewritten, fp: "x"}
	down := &opRole{name: "down"}
	m := NewManager(dirs, log.New(io.Discard, "", 0), up, down)
	m.SetPrereq("down", func(any) (string, error) {
		if h := m.Held("up"); h != nil && h.WaitingFor == "" {
			return "up", errors.New("up is blocked: " + h.Reason)
		}
		return "", nil
	})
	for _, n := range []string{"up", "down"} {
		if _, err := m.Put(n, []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 6; i++ {
		m.ConvergeNow(ctx, "up")
		m.ConvergeNow(ctx, "down")
	}
	if down.calls != 0 {
		t.Fatalf("the dependant ran %d times behind a blocked prerequisite", down.calls)
	}
	c := m.Common("down")
	if c.State != "error" || c.Retry == nil || c.Retry.Class != "prerequisite_blocked" || c.Retry.WaitingFor != "up" {
		t.Fatalf("%+v %+v", c, c.Retry)
	}
	up.err, up.fp = nil, "fixed"
	m.ConvergeNow(ctx, "up")
	m.ConvergeNow(ctx, "down")
	if down.calls != 1 || m.Common("down").State != "ready" || m.Common("down").Retry != nil {
		t.Fatalf("calls=%d %+v", down.calls, m.Common("down"))
	}
}
