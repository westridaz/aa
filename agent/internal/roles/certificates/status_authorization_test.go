package certificates

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"adguard-admin/agent/internal/activation"
	"adguard-admin/agent/internal/config"
)

// authorizeDoH installs a REAL activation store holding a valid, unexpired "doh" grant, the way the manager's
// authorization reaches a production agent, and restores the previous store afterwards.
func authorizeDoH(t *testing.T) {
	t.Helper()
	st := &activation.Store{Path: activation.PathIn(config.Dirs{State: t.TempDir()})}
	if err := st.Replace([]activation.Grant{{Kind: "doh", Scope: activation.ScopeTest, ID: "auth-r626", Expires: time.Now().Add(48 * time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	activation.Install(st)
	t.Cleanup(func() { activation.Install(nil) })
}

func statusOf(t *testing.T, g *rig) map[string]any {
	t.Helper()
	b, err := g.role.Status(context.Background(), nil, toCommon())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(b) // what travels to the manager
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// R6.2.6 (live finding): a production build runs this role through run-time activation. "available" is the
// compile-time flag and stays false; the role must report that it is authorized and ready instead of looking absent.
func TestAnActivatedRoleInAProductionBuildIsReadyNotAbsent(t *testing.T) {
	g := newRig(t)
	Available = false // a production build: the compile-time flag is closed
	authorizeDoH(t)
	if _, err := g.role.Decode([]byte(`{"tls_name":"` + name + `"}`)); err != nil {
		t.Fatalf("an authorized role must accept its spec: %v", err)
	}
	if err := g.converge(); err != nil {
		t.Fatal(err)
	}
	defer g.role.Stop()
	st := statusOf(t, g)
	if st["available"] != false || st["authorized"] != true || st["ready"] != true {
		t.Fatalf("available=%v authorized=%v ready=%v, want false/true/true", st["available"], st["authorized"], st["ready"])
	}
	exportStatus(t, "certificates-authorized", st)
}

func TestWithoutAuthorizationTheRoleStaysClosedAndNeverReady(t *testing.T) {
	g := newRig(t)
	if err := g.converge(); err != nil { // converged while the lock was open (test build) ...
		t.Fatal(err)
	}
	defer g.role.Stop()
	Available = false // ... and a production build has no grant: closed
	activation.Install(nil)
	st := statusOf(t, g)
	if st["available"] != false || st["authorized"] != false || st["ready"] != false {
		t.Fatalf("a locked role reported %v/%v/%v", st["available"], st["authorized"], st["ready"])
	}
	exportStatus(t, "certificates-locked", st)
	if _, err := g.role.Decode([]byte(`{"tls_name":"` + name + `"}`)); err == nil {
		t.Fatal("a locked build accepted an enabled spec")
	}
}

func TestAnExpiredCertificateIsNeverReadyEvenWhenAuthorized(t *testing.T) {
	g := newRig(t)
	authorizeDoH(t)
	Available = false
	if err := g.converge(); err != nil {
		t.Fatal(err)
	}
	defer g.role.Stop()
	g.role.y.Now = func() time.Time { return time.Now().Add(90 * 24 * time.Hour) } // far beyond the certificate's validity
	st := statusOf(t, g)
	if st["ready"] != false {
		t.Fatalf("an expired certificate reported ready: %v", st)
	}
	exportStatus(t, "certificates-expired", st)
}

// exportStatus writes the exact JSON the agent sends, for the manager's own regression test (the manager-to-agent
// boundary job reads these files with the real manager code).
func exportStatus(t *testing.T, name string, st map[string]any) {
	t.Helper()
	dir := os.Getenv("AGENT_STATUS_EXPORT")
	if dir == "" {
		return
	}
	raw, _ := json.MarshalIndent(st, "", " ")
	if err := os.WriteFile(filepath.Join(dir, name+".json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}
