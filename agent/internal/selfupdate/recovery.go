package selfupdate

// Preserved previous binary, upgrade record and restart recovery (R6.5).
//
// Before the running binary is replaced, the verified current one is copied to
// `<exe>.prev` and a record is written to the agent's protected state directory.
// If the new binary does not come up healthy it is rolled back to that copy:
//   - the manager confirms the upgrade only after it has freshly verified the
//     agent's runtime (see POST /v1/self-update/confirm);
//   - a new binary that is restarted more than MaxBoots times without that
//     confirmation (a crash loop) puts the previous binary back at its next start.
//
// None of this claims that a configuration written by a newer agent is safe for an
// arbitrary older binary: the downgrade refusal (Required) is the protection, and
// a manual rollback is refused when it would lose a capability the active
// configuration needs.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// MaxBoots is how many starts an unconfirmed upgraded binary gets before the
// previous one is restored.
const MaxBoots = 3

// Phases of an upgrade record.
const (
	PhasePrepared   = "prepared"    // previous binary saved, nothing replaced yet
	PhaseInstalled  = "installed"   // the new binary is in place, not yet confirmed
	PhaseConfirmed  = "confirmed"   // the manager verified the runtime after the upgrade
	PhaseRolledBack = "rolled_back" // the previous binary was restored
)

// Record is persisted as upgrade.json (0600) in the state directory.
type Record struct {
	From     string    `json:"from"`
	To       string    `json:"to"`
	Phase    string    `json:"phase"`
	At       time.Time `json:"at"`
	Boots    int       `json:"boots"`
	PrevSHA  string    `json:"prev_sha256"`
	NewSHA   string    `json:"new_sha256"`
	Reason   string    `json:"reason,omitempty"`
	PrevPath string    `json:"prev_path"`
}

func recordPath(stateDir string) string { return filepath.Join(stateDir, "upgrade.json") }

// ReadRecord returns the stored record, or nil when there is none.
func ReadRecord(stateDir string) (*Record, error) {
	raw, err := os.ReadFile(recordPath(stateDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r Record
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("upgrade record is corrupt: %w", err)
	}
	return &r, nil
}

func writeRecord(stateDir string, r *Record) error {
	raw, _ := json.MarshalIndent(r, "", "  ")
	tmp := recordPath(stateDir) + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, recordPath(stateDir))
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// savePrevious copies exe to exe.prev atomically and returns its SHA-256.
func savePrevious(exe string) (string, string, error) {
	prev := exe + ".prev"
	tmp := prev + ".tmp"
	src, err := os.Open(exe)
	if err != nil {
		return "", "", err
	}
	defer src.Close()
	dst, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return "", "", err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(dst, h), src); err != nil {
		dst.Close()
		os.Remove(tmp)
		return "", "", err
	}
	if err := dst.Chmod(0o755); err != nil {
		dst.Close()
		os.Remove(tmp)
		return "", "", err
	}
	if err := dst.Close(); err != nil {
		os.Remove(tmp)
		return "", "", err
	}
	if err := os.Rename(tmp, prev); err != nil {
		os.Remove(tmp)
		return "", "", err
	}
	return prev, hex.EncodeToString(h.Sum(nil)), nil
}

// Rollback puts the preserved previous binary back after checking its hash.
func Rollback(stateDir, exe, reason string) (*Record, error) {
	r, err := ReadRecord(stateDir)
	if err != nil {
		return nil, err
	}
	if r == nil || r.PrevPath == "" {
		return nil, errors.New("there is no preserved previous binary")
	}
	got, err := sha256File(r.PrevPath)
	if err != nil {
		return nil, fmt.Errorf("the preserved binary cannot be read: %w", err)
	}
	if got != r.PrevSHA {
		return nil, errors.New("the preserved binary no longer matches its recorded checksum; refusing to restore it")
	}
	tmp := exe + ".restore"
	if err := copyFile(r.PrevPath, tmp); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, exe); err != nil {
		os.Remove(tmp)
		return nil, err
	}
	r.Phase, r.Reason = PhaseRolledBack, reason
	if err := writeRecord(stateDir, r); err != nil {
		return nil, err
	}
	return r, nil
}

func copyFile(from, to string) error {
	src, err := os.Open(from)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		return err
	}
	if err := dst.Chmod(0o755); err != nil {
		dst.Close()
		return err
	}
	return dst.Close()
}

// Confirm marks an installed upgrade as verified. It refuses a version that is not the one installed.
func Confirm(stateDir, runningVersion string) (*Record, error) {
	r, err := ReadRecord(stateDir)
	if err != nil {
		return nil, err
	}
	if r == nil || r.Phase != PhaseInstalled {
		return r, nil // nothing pending: confirming is idempotent
	}
	if r.To != runningVersion {
		return nil, fmt.Errorf("the pending upgrade is to %q but %q is running", r.To, runningVersion)
	}
	r.Phase = PhaseConfirmed
	return r, writeRecord(stateDir, r)
}

// Recover runs at agent start. It returns restored=true when it put the previous
// binary back and the process must exit so the service manager starts it.
func Recover(stateDir, exe, runningVersion string) (rec *Record, restored bool, err error) {
	r, err := ReadRecord(stateDir)
	if err != nil || r == nil {
		return r, false, err
	}
	switch r.Phase {
	case PhasePrepared:
		if runningVersion == r.To { // the rename happened but the phase did not get written
			r.Phase = PhaseInstalled
		} else { // the upgrade never replaced anything: forget it
			os.Remove(recordPath(stateDir))
			return nil, false, nil
		}
		fallthrough
	case PhaseInstalled:
		if runningVersion != r.To { // an unexpected binary is running; leave the record for the operator
			return r, false, nil
		}
		r.Boots++
		if r.Boots > MaxBoots {
			if _, err := Rollback(stateDir, exe, fmt.Sprintf("the upgraded binary was restarted %d times without being confirmed", r.Boots-1)); err != nil {
				return r, false, err
			}
			rr, _ := ReadRecord(stateDir)
			return rr, true, nil
		}
		return r, false, writeRecord(stateDir, r)
	}
	return r, false, nil
}
