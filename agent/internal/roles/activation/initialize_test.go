package activation

import (
	"os"
	"path/filepath"
	"testing"

	act "adguard-admin/agent/internal/activation"
	"adguard-admin/agent/internal/config"
)

// R6.3 L1: the role gives a fresh host a valid empty store, and never replaces or repairs an existing one.
func TestAFreshAgentInitializesAValidEmptyStoreAndAnExistingCorruptOneIsLeftAlone(t *testing.T) {
	t.Cleanup(func() { act.Install(nil) })
	d := config.Dirs{State: filepath.Join(t.TempDir(), "state")}
	if err := os.MkdirAll(d.State, 0o700); err != nil {
		t.Fatal(err)
	}
	r := New(d, nil)
	raw, err := os.ReadFile(act.PathIn(d))
	if err != nil || string(raw) != "[]\n" {
		t.Fatalf("a fresh agent must hold a valid empty store: %q %v", raw, err)
	}
	if g := act.Reported(); g == nil || len(g) != 0 {
		t.Fatalf("a fresh agent must report an empty list, got %#v", g)
	}
	_ = r

	d2 := config.Dirs{State: filepath.Join(t.TempDir(), "state")}
	_ = os.MkdirAll(d2.State, 0o700)
	if err := os.WriteFile(act.PathIn(d2), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	New(d2, nil)
	raw, _ = os.ReadFile(act.PathIn(d2))
	if string(raw) != "{corrupt" {
		t.Fatalf("a corrupt store was replaced: %q", raw)
	}
	if act.Reported() != nil {
		t.Fatal("a corrupt store must stay unconfirmed (nil, serialized as null)")
	}
}
