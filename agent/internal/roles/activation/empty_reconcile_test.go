package activation

import (
	"encoding/json"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	act "adguard-admin/agent/internal/activation"
	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/roles"
	"context"
)

// R6.3 L1, second finding: the manager hands the role an EXPLICIT empty grant list. It must be persisted as [] (never null) and reported as [] through every
// reconciliation, through a transition from a real grant back to none, and across an agent restart.

func reportedJSON(t *testing.T) string {
	t.Helper()
	raw, err := json.Marshal(act.Reported())
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func start(t *testing.T, d config.Dirs) *roles.Manager {
	t.Helper()
	m := roles.NewManager(d, log.New(io.Discard, "", 0), New(d, nil))
	if err := m.Load(); err != nil {
		t.Fatal(err)
	}
	return m
}

func put(t *testing.T, m *roles.Manager, body string) {
	t.Helper()
	if _, err := m.Put("activation", []byte(body)); err != nil {
		t.Fatal(err)
	}
	m.ConvergeNow(context.Background(), "activation")
}

func stored(t *testing.T, d config.Dirs) string {
	t.Helper()
	raw, err := os.ReadFile(act.PathIn(d))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(raw))
}

func TestAnExplicitEmptyGrantListIsPersistedAndReportedAsAnEmptyListThroughEveryReconciliationAndRestart(t *testing.T) {
	t.Cleanup(func() { act.Install(nil) })
	d := config.Dirs{Config: filepath.Join(t.TempDir(), "c"), State: filepath.Join(t.TempDir(), "s")}
	for _, p := range []string{d.Config, d.State, d.Desired(), d.Status()} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	m := start(t, d)
	if got := stored(t, d); got != "[]" || reportedJSON(t) != "[]" {
		t.Fatalf("initialized empty store: file %q reported %s", got, reportedJSON(t))
	}
	put(t, m, `{"grants":[]}`)
	for i := 0; i < 3; i++ { // repeated reconciliation
		m.ConvergeNow(context.Background(), "activation")
		if got := stored(t, d); got != "[]" {
			t.Fatalf("pass %d persisted %q, want []", i, got)
		}
		if reportedJSON(t) != "[]" {
			t.Fatalf("pass %d reported %s, want []", i, reportedJSON(t))
		}
	}
	// a real grant, then back to none: the file is rewritten as [] again, not null
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	put(t, m, `{"grants":[{"kind":"dot","scope":"test","id":"a-1","expires":"`+exp+`"}]}`)
	if g := act.Reported(); len(g) != 1 {
		t.Fatalf("a live grant must be reported: %v", g)
	}
	put(t, m, `{"grants":[]}`)
	if got := stored(t, d); got != "[]" || reportedJSON(t) != "[]" {
		t.Fatalf("after the grant was withdrawn: file %q reported %s", got, reportedJSON(t))
	}
	// agent restart: a new process state over the same directories
	act.Install(nil)
	m2 := start(t, d)
	if reportedJSON(t) != "[]" {
		t.Fatalf("after a restart (before the first reconciliation) reported %s, want []", reportedJSON(t))
	}
	m2.ConvergeNow(context.Background(), "activation")
	if got := stored(t, d); got != "[]" || reportedJSON(t) != "[]" {
		t.Fatalf("after a restart and a reconciliation: file %q reported %s", got, reportedJSON(t))
	}
}
