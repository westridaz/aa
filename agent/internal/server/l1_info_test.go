package server

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"os"
	"path/filepath"
	"testing"
	"time"

	act "adguard-admin/agent/internal/activation"
	"adguard-admin/agent/internal/roles"
	roleact "adguard-admin/agent/internal/roles/activation"
)

// R6.3 L1: /v1/info reports the grants the host holds as a LIST when the store is confirmed (an empty list for a valid empty store) and as null
// when it cannot be confirmed. The manager's release-eligibility accepts only a list.

func infoActivationRaw(t *testing.T, f *fixture) string {
	t.Helper()
	resp, err := f.good(t).Get(f.srv.URL + "/v1/info")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var doc map[string]json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	raw, present := doc["activation"]
	if !present {
		t.Fatal("the info document has no activation key")
	}
	return string(raw)
}

func TestInfoReportsAnEmptyListForAConfirmedEmptyStoreOfAFreshAgent(t *testing.T) {
	f := newFixture(t, nil)
	roleact.New(f.dirs, nil) // what the agent does at start: initialize, load, install the process-wide store
	t.Cleanup(func() { act.Install(nil) })
	if got := infoActivationRaw(t, f); got != "[]" {
		t.Fatalf("a fresh agent with a valid empty store reported %s, want []", got)
	}
}

func TestInfoKeepsEveryUnknownStateUnconfirmedAsNull(t *testing.T) {
	t.Cleanup(func() { act.Install(nil) })
	f := newFixture(t, nil)

	act.Install(nil)
	if got := infoActivationRaw(t, f); got != "null" {
		t.Fatalf("no installed store reported %s, want null", got)
	}

	path := act.PathIn(f.dirs)
	st := &act.Store{Path: path}
	if err := st.Load(); err != nil { // missing file: loads as empty, which is not a confirmation
		t.Fatal(err)
	}
	act.Install(st)
	if got := infoActivationRaw(t, f); got != "null" {
		t.Fatalf("a missing store reported %s, want null", got)
	}

	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	st = &act.Store{Path: path}
	_ = st.Load()
	act.Install(st)
	if got := infoActivationRaw(t, f); got != "null" {
		t.Fatalf("a corrupt store reported %s, want null", got)
	}

	// valid, then it vanishes: no longer confirmed
	_ = os.Remove(path)
	if err := (&act.Store{Path: path}).Initialize(); err != nil {
		t.Fatal(err)
	}
	st = &act.Store{Path: path}
	if err := st.Load(); err != nil {
		t.Fatal(err)
	}
	act.Install(st)
	if got := infoActivationRaw(t, f); got != "[]" {
		t.Fatalf("setup: %s", got)
	}
	_ = os.Remove(path)
	if got := infoActivationRaw(t, f); got != "null" {
		t.Fatalf("a store whose file vanished reported %s, want null", got)
	}
	if _, err := os.Stat(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
}

func TestInfoReportsALiveGrantAsAOneElementList(t *testing.T) {
	t.Cleanup(func() { act.Install(nil) })
	f := newFixture(t, nil)
	st := &act.Store{Path: act.PathIn(f.dirs)}
	if err := st.Replace([]act.Grant{{Kind: "dot", Scope: "test", ID: "a-1", Expires: time.Now().Add(time.Hour)}}); err != nil {
		t.Fatalf("grant shape: %v", err)
	}
	act.Install(st)
	var l []map[string]any
	if err := json.Unmarshal([]byte(infoActivationRaw(t, f)), &l); err != nil || len(l) != 1 || l[0]["kind"] != "dot" {
		t.Fatalf("a live grant must be reported: %v %v", l, err)
	}
}

// R6.3 L1: through the real manager reconciliation of an explicit empty grant list, repeated, and across an agent restart, /v1/info keeps reporting [].
func TestInfoStaysAnEmptyListThroughManagerReconciliationAndRestart(t *testing.T) {
	t.Cleanup(func() { act.Install(nil) })
	f := newFixture(t, nil)
	for _, p := range []string{f.dirs.Desired(), f.dirs.Status()} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	m := roles.NewManager(f.dirs, log.New(io.Discard, "", 0), roleact.New(f.dirs, nil))
	if _, err := m.Put("activation", []byte(`{"grants":[]}`)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		m.ConvergeNow(context.Background(), "activation")
		if got := infoActivationRaw(t, f); got != "[]" {
			t.Fatalf("pass %d: /v1/info reported %s, want []", i, got)
		}
	}
	act.Install(nil) // restart: a new process over the same directories
	m2 := roles.NewManager(f.dirs, log.New(io.Discard, "", 0), roleact.New(f.dirs, nil))
	if err := m2.Load(); err != nil {
		t.Fatal(err)
	}
	if got := infoActivationRaw(t, f); got != "[]" {
		t.Fatalf("after a restart /v1/info reported %s, want []", got)
	}
	m2.ConvergeNow(context.Background(), "activation")
	if got := infoActivationRaw(t, f); got != "[]" {
		t.Fatalf("after a restart and a reconciliation /v1/info reported %s, want []", got)
	}
}
