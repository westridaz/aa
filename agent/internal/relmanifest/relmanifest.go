// Package relmanifest builds and verifies the release manifest that ships next
// to the agent binaries (R6.4). It names exactly what a release artifact is:
// the explicit release version, the build commit and agent source tree, the Go
// toolchain, every module the binaries were linked from, and per architecture
// the binary's SHA-256 and size, plus compatibility metadata.
package relmanifest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Schema is the manifest format version.
const Schema = 1

// File describes one binary.
type File struct {
	GoOS   string `json:"goos"`
	GoArch string `json:"goarch"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Module is one linked Go module.
type Module struct {
	Path    string `json:"path"`
	Version string `json:"version"`
	Sum     string `json:"sum,omitempty"`
}

// Manifest is manifest.json.
type Manifest struct {
	Schema      int             `json:"schema"`
	Version     string          `json:"version"`     // the explicit release version
	Commit      string          `json:"commit"`      // the build commit
	SourceTree  string          `json:"source_tree"` // git tree hash of agent/, unchanged by documentation-only commits
	GoVersion   string          `json:"go_version"`  // the exact toolchain that built the binaries
	Modules     []Module        `json:"modules"`     // the exact dependency versions
	Files       map[string]File `json:"files"`       // "linux/amd64" -> file
	Artifact    []string        `json:"artifact_capabilities"`
	Compat      Compat          `json:"compat"`
	GeneratedAt time.Time       `json:"generated_at,omitempty"`
}

// Compat is compatibility metadata the control plane checks before offering an artifact.
type Compat struct {
	// MinManagerSchema is the oldest manifest schema a manager must understand to use this artifact.
	MinManagerSchema int `json:"min_manager_schema"`
	// RollbackSafeTo lists releases this one can be rolled back to without losing a capability
	// the configuration may need; empty means "check capabilities before any rollback".
	RollbackSafeTo []string `json:"rollback_safe_to,omitempty"`
}

// SameModules reports whether two module lists are identical.
func SameModules(a, b []Module) bool {
	if len(a) != len(b) {
		return false
	}
	x := append([]Module(nil), a...)
	y := append([]Module(nil), b...)
	sort.Slice(x, func(i, j int) bool { return x[i].Path < x[j].Path })
	sort.Slice(y, func(i, j int) bool { return y[i].Path < y[j].Path })
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

// BinaryName is the shipped file name for an architecture.
func BinaryName(arch string) string { return "adguard-admin-agent-linux-" + arch }

// SumFile returns the SHA-256 and size of a file.
func SumFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

// Build fills Files for the given architectures from dir.
func Build(dir string, m *Manifest, arches []string) error {
	m.Files = map[string]File{}
	for _, a := range arches {
		sum, size, err := SumFile(filepath.Join(dir, BinaryName(a)))
		if err != nil {
			return fmt.Errorf("%s: %w", a, err)
		}
		m.Files["linux/"+a] = File{GoOS: "linux", GoArch: a, SHA256: sum, Size: size}
	}
	return nil
}

// Write stores the manifest as manifest.json.
func Write(dir string, m *Manifest) error {
	sort.Slice(m.Modules, func(i, j int) bool { return m.Modules[i].Path < m.Modules[j].Path })
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "manifest.json"), append(raw, '\n'), 0o644)
}

// Read parses manifest.json from dir.
func Read(dir string) (*Manifest, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("manifest.json: %w", err)
	}
	return &m, m.Validate()
}

// Validate checks the manifest is complete and self-consistent.
func (m *Manifest) Validate() error {
	if m.Schema != Schema {
		return fmt.Errorf("manifest schema %d is not understood (want %d)", m.Schema, Schema)
	}
	if strings.TrimSpace(m.Version) == "" || m.Version == "dev" || m.Version == "unknown" {
		return errors.New("the manifest has no explicit release version")
	}
	if m.Commit == "" || m.Commit == "unknown" {
		return errors.New("the manifest has no build commit")
	}
	if m.GoVersion == "" || len(m.Modules) == 0 || len(m.Files) == 0 {
		return errors.New("the manifest lacks the toolchain, the modules or the files")
	}
	for k, f := range m.Files {
		if len(f.SHA256) != 64 || f.Size <= 0 || k != f.GoOS+"/"+f.GoArch {
			return fmt.Errorf("manifest entry %q is malformed", k)
		}
		if _, err := hex.DecodeString(f.SHA256); err != nil {
			return fmt.Errorf("manifest entry %q has a bad checksum", k)
		}
	}
	return nil
}

// VerifyFiles checks every file in dir against the manifest and returns one error per bad file.
func (m *Manifest) VerifyFiles(dir string) map[string]error {
	bad := map[string]error{}
	for k, f := range m.Files {
		sum, size, err := SumFile(filepath.Join(dir, BinaryName(f.GoArch)))
		switch {
		case err != nil:
			bad[k] = err
		case sum != f.SHA256 || size != f.Size:
			bad[k] = fmt.Errorf("checksum mismatch: file is %s (%d bytes), manifest says %s (%d bytes)", sum, size, f.SHA256, f.Size)
		}
	}
	return bad
}
