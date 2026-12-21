package activation

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestL1RedSnapshotOfAnInitializedEmptyStoreIsAnEmptyList(t *testing.T) {
	p := filepath.Join(t.TempDir(), "activation.json")
	os.WriteFile(p, []byte("[]\n"), 0o600)
	s := &Store{Path: p}
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(s.Snapshot())
	if string(raw) != "[]" {
		t.Fatalf("an initialized valid empty store serialized as %s, want []", raw)
	}
}
