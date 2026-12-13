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

	"adguard-admin/agent/internal/config"
)

type fakeRole struct {
	fail     bool
	converge int
}

func (f *fakeRole) Name() string { return "fake" }
func (f *fakeRole) Decode(raw []byte) (any, error) {
	var v map[string]any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	if v["bad"] == true {
		return nil, errors.New("bad spec")
	}
	return v, nil
}
func (f *fakeRole) Converge(_ context.Context, spec any, hash string, report Reporter) (Outcome, error) {
	f.converge++
	report("installing", "working")
	if f.fail {
		return Outcome{}, errors.New("boom")
	}
	enabled := spec.(map[string]any)["enabled"] != false
	return Outcome{Version: "1.2.3", Enabled: enabled}, nil
}
func (f *fakeRole) Status(_ context.Context, spec any, c Common) (any, error) {
	return map[string]any{"state": c.State, "applied_hash": c.AppliedHash, "version": c.Version, "message": c.Message}, nil
}

func TestManagerLifecycle(t *testing.T) {
	dirs := config.Dirs{Config: t.TempDir(), State: t.TempDir()}
	role := &fakeRole{}
	m := NewManager(dirs, log.New(io.Discard, "", 0), role)
	ctx := context.Background()

	if _, err := m.Put("fake", []byte(`{"bad":true}`)); err == nil {
		t.Fatal("invalid spec accepted")
	}
	if m.Common("fake").State != "absent" {
		t.Fatal("state changed by a rejected spec")
	}
	hash, err := m.Put("fake", []byte(`{"enabled":true,"x":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if h := m.DesiredHash("fake"); h == nil || *h != hash {
		t.Fatal("desired hash not recorded")
	}
	if m.Common("fake").State != "installing" {
		t.Fatalf("state after PUT: %s", m.Common("fake").State)
	}
	m.ConvergeNow(ctx, "fake")
	c := m.Common("fake")
	if c.State != "ready" || c.AppliedHash != hash || c.Version != "1.2.3" || c.LastChange == "" {
		t.Fatalf("after converge: %+v", c)
	}
	if _, err := os.Stat(filepath.Join(dirs.Status(), "fake.json")); err != nil {
		t.Fatal("status not persisted")
	}

	// Failure flips to error with the message, keeps the applied hash.
	role.fail = true
	m.ConvergeNow(ctx, "fake")
	c = m.Common("fake")
	if c.State != "error" || c.Message != "boom" || c.AppliedHash != hash {
		t.Fatalf("after failure: %+v", c)
	}

	// Disabled spec converges to stopped.
	role.fail = false
	if _, err := m.Put("fake", []byte(`{"enabled":false}`)); err != nil {
		t.Fatal(err)
	}
	m.ConvergeNow(ctx, "fake")
	if m.Common("fake").State != "stopped" {
		t.Fatalf("expected stopped, got %s", m.Common("fake").State)
	}

	// A fresh manager restores desired spec and applied hash from disk.
	m2 := NewManager(dirs, log.New(io.Discard, "", 0), &fakeRole{})
	if err := m2.Load(); err != nil {
		t.Fatal(err)
	}
	if m2.DesiredHash("fake") == nil || m2.Common("fake").AppliedHash == "" {
		t.Fatalf("not restored: %+v", m2.Common("fake"))
	}
	st, _ := m2.Status(ctx, "fake")
	if st.(map[string]any)["version"] != "1.2.3" {
		t.Fatalf("status after reload: %v", st)
	}
}

// gatedRole converges only when released, so a test can store a newer spec
// while an older one is still being applied.
type gatedRole struct {
	fakeRole
	entered chan struct{}
	release chan struct{}
	failOld bool
}

func (b *gatedRole) Converge(ctx context.Context, spec any, hash string, report Reporter) (Outcome, error) {
	b.entered <- struct{}{}
	<-b.release
	if b.failOld {
		return Outcome{}, errors.New("old spec failed")
	}
	return Outcome{Version: "1.2.3", Enabled: true}, nil
}

// A completion for a spec that has since been replaced must not make the newer
// spec look applied or ready: the applied hash says what really happened, the
// state stays that of the newer spec, and it is converged next.
func TestObsoleteConvergeResultDoesNotCompleteTheNewerSpec(t *testing.T) {
	for _, failOld := range []bool{false, true} {
		dirs := config.Dirs{Config: t.TempDir(), State: t.TempDir()}
		role := &gatedRole{entered: make(chan struct{}, 4), release: make(chan struct{}), failOld: failOld}
		m := NewManager(dirs, log.New(io.Discard, "", 0), role)
		h1, err := m.Put("fake", []byte(`{"enabled":true,"v":1}`))
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { m.ConvergeNow(context.Background(), "fake"); close(done) }()
		<-role.entered // spec 1 is converging
		h2, err := m.Put("fake", []byte(`{"enabled":true,"v":2}`))
		if err != nil {
			t.Fatal(err)
		}
		role.release <- struct{}{}
		<-done
		c := m.Common("fake")
		if c.DesiredHash != h2 || c.State != "installing" {
			t.Fatalf("failOld=%v: the newer spec was completed by an obsolete result: %+v", failOld, c)
		}
		if failOld && c.AppliedHash == h1 {
			t.Fatal("a failed convergence recorded an applied hash")
		}
		if !failOld && c.AppliedHash != h1 {
			t.Fatalf("the spec that was applied is recorded as it truly is: %+v", c)
		}
		if c.AppliedHash == h2 {
			t.Fatal("the newer spec must not count as applied")
		}
		// The newer spec is then converged normally.
		go func() { role.release <- struct{}{} }()
		role.failOld = false
		m.ConvergeNow(context.Background(), "fake")
		if c := m.Common("fake"); c.State != "ready" || c.AppliedHash != h2 {
			t.Fatalf("the newer spec did not converge afterwards: %+v", c)
		}
	}
}
