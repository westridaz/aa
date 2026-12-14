package relmanifest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(t *testing.T) (string, *Manifest) {
	dir := t.TempDir()
	for _, a := range []string{"amd64", "arm64"} {
		os.WriteFile(filepath.Join(dir, BinaryName(a)), []byte("binary "+a), 0o755)
	}
	m := &Manifest{Schema: Schema, Version: "0.6.0-rc1", Commit: "abc", GoVersion: "go1.26.12", Modules: []Module{{Path: "x", Version: "v1"}}}
	if err := Build(dir, m, []string{"amd64", "arm64"}); err != nil {
		t.Fatal(err)
	}
	return dir, m
}

func TestRoundTripAndVerify(t *testing.T) {
	dir, m := fixture(t)
	if err := Write(dir, m); err != nil {
		t.Fatal(err)
	}
	got, err := Read(dir)
	if err != nil || got.Version != "0.6.0-rc1" || len(got.Files) != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	if bad := got.VerifyFiles(dir); len(bad) != 0 {
		t.Fatalf("%v", bad)
	}
}

func TestACorruptedBinaryIsDetected(t *testing.T) {
	dir, m := fixture(t)
	Write(dir, m)
	os.WriteFile(filepath.Join(dir, BinaryName("arm64")), []byte("tampered"), 0o755)
	bad := m.VerifyFiles(dir)
	if len(bad) != 1 || bad["linux/arm64"] == nil || !strings.Contains(bad["linux/arm64"].Error(), "checksum mismatch") {
		t.Fatalf("%v", bad)
	}
	os.Remove(filepath.Join(dir, BinaryName("amd64")))
	if bad := m.VerifyFiles(dir); len(bad) != 2 {
		t.Fatalf("a missing file must be reported: %v", bad)
	}
}

func TestIncompleteManifestsAreRejected(t *testing.T) {
	_, base := fixture(t)
	for name, mut := range map[string]func(*Manifest){
		"dev version":  func(m *Manifest) { m.Version = "dev" },
		"no version":   func(m *Manifest) { m.Version = "" },
		"no commit":    func(m *Manifest) { m.Commit = "" },
		"no toolchain": func(m *Manifest) { m.GoVersion = "" },
		"no modules":   func(m *Manifest) { m.Modules = nil },
		"bad schema":   func(m *Manifest) { m.Schema = 9 },
		"bad key": func(m *Manifest) {
			f := m.Files["linux/amd64"]
			delete(m.Files, "linux/amd64")
			m.Files["linux/arm"] = f
		},
		"short sum": func(m *Manifest) { f := m.Files["linux/amd64"]; f.SHA256 = "abc"; m.Files["linux/amd64"] = f },
	} {
		c := *base
		c.Files = map[string]File{}
		for k, v := range base.Files {
			c.Files[k] = v
		}
		mut(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestSameModules(t *testing.T) {
	a := []Module{{Path: "a", Version: "v1"}, {Path: "b", Version: "v2"}}
	b := []Module{{Path: "b", Version: "v2"}, {Path: "a", Version: "v1"}}
	if !SameModules(a, b) {
		t.Fatal("order must not matter")
	}
	if SameModules(a, []Module{{Path: "a", Version: "v1"}, {Path: "b", Version: "v3"}}) || SameModules(a, a[:1]) {
		t.Fatal("a different version or count must differ")
	}
}
