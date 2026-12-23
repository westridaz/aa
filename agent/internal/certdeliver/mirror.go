package certdeliver

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"

	"adguard-admin/agent/internal/certstore"
)

// The mirror is the optional copy at /etc/adguardhome/certs/{fullchain,privkey}.pem, for a consumer that reads those fixed paths.
//
// Another writer (the existing certificate receiver) may own those files. The rules: off by default; the first write over existing files
// needs the fingerprint of exactly those files, as the operator approved it; after that every write first checks that the files are
// still what this agent wrote. If they are not, someone else writes there: the mirror stops, says so, and overwrites nothing until the
// operator decides again. Two files cannot be replaced in one step, so the write is journalled and a half-finished one is completed or
// undone, never left unnoticed. The store stays the authoritative copy.

const (
	MirrorCertPath = "/etc/adguardhome/certs/fullchain.pem"
	MirrorKeyPath  = "/etc/adguardhome/certs/privkey.pem"

	MirrorOff           = "off"
	MirrorCurrent       = "current"
	MirrorForeign       = "foreign_writer"
	MirrorTakeover      = "takeover_required"
	MirrorUnsafe        = "unsafe_target"      // a symbolic link, not a regular file, or a directory others can write
	MirrorPermissions   = "unsafe_permissions" // the existing key is accessible to other users
	MirrorError         = "write_failed"
	MirrorKeyExposed    = ReasonKeyExposed
	MirrorServiceCannot = ReasonServiceCannot
)

// MirrorStatus is what the manager reads.
type MirrorStatus struct {
	Enabled bool   `json:"enabled"`
	State   string `json:"state"`
	// Leaf is what this agent last wrote; ExistingLeaf is what the files hold now ("" when absent or unreadable).
	Leaf         string `json:"leaf_fingerprint,omitempty"`
	ExistingLeaf string `json:"existing_leaf_fingerprint,omitempty"`
}

type mirrorRecord struct {
	Enabled     bool   `json:"enabled"`
	State       string `json:"state,omitempty"`
	Leaf        string `json:"leaf,omitempty"`
	CertSHA     string `json:"cert_sha,omitempty"` // of what this agent wrote last
	KeySHA      string `json:"key_sha,omitempty"`
	PendingCert string `json:"pending_cert_sha,omitempty"` // journal of a write in progress
	PendingKey  string `json:"pending_key_sha,omitempty"`
	TakenOver   string `json:"taken_over,omitempty"` // the approval already used: it never works a second time
}

// Mirror writes the pair.
type Mirror struct {
	CertPath, KeyPath string
	Chown             func(path string, uid, gid int) error // tests; nil is os.Chown
	afterKey          func()                                // tests: between the two renames
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

type target struct {
	exists   bool
	bytes    []byte
	mode     os.FileMode
	uid, gid int
}

// read looks at one file without following a link.
func readTarget(path string) (target, string) {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return target{}, ""
	}
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > certstore.MaxCertBytes {
		return target{}, MirrorUnsafe
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return target{}, MirrorUnsafe
	}
	uid, gid := ownerOf(fi)
	return target{true, b, fi.Mode().Perm(), uid, gid}, ""
}

func (m *Mirror) dirProblem() string {
	dir := filepath.Dir(m.CertPath)
	fi, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil || !fi.IsDir() || fi.Mode().Perm()&0o022 != 0 {
		return MirrorUnsafe
	}
	return ""
}

// ours says whether both files are exactly what this agent wrote, or a mix of its last and its interrupted write.
func (r *mirrorRecord) ours(c, k target) bool {
	is := func(t target, last, pending string) bool {
		if !t.exists {
			return false
		}
		s := sum(t.bytes)
		return s == last || (pending != "" && s == pending)
	}
	return is(c, r.CertSHA, r.PendingCert) && is(k, r.KeySHA, r.PendingKey)
}

// inspect looks for a foreign writer without changing any file. It reports whether the record changed.
func (m *Mirror) inspect(r *mirrorRecord) bool {
	if !r.Enabled || r.State != MirrorCurrent {
		return false
	}
	c, p1 := readTarget(m.CertPath)
	k, p2 := readTarget(m.KeyPath)
	if p1 == "" && p2 == "" && r.ours(c, k) {
		return false
	}
	r.State = MirrorForeign
	return true
}

func (m *Mirror) status(r *mirrorRecord) MirrorStatus {
	st := MirrorStatus{Enabled: r.Enabled, State: r.State, Leaf: r.Leaf}
	if st.State == "" {
		st.State = MirrorOff
	}
	c, p1 := readTarget(m.CertPath)
	k, p2 := readTarget(m.KeyPath)
	if p1 == "" && p2 == "" && c.exists && k.exists {
		if i, err := certstore.Structural(c.bytes, k.bytes); err == nil {
			st.ExistingLeaf = i.Fingerprint
		}
	}
	return st
}

// apply brings the pair to the given generation. journal persists the record; exposed measures the written key as the service users.
func (m *Mirror) apply(r *mirrorRecord, req MirrorRequest, certPEM, keyPEM []byte, leaf string, journal func() error, exposed func(string) string) {
	if !req.Enabled {
		*r = mirrorRecord{State: MirrorOff} // the files are left as they are; this agent no longer claims them
		return
	}
	stop := func(state string) { r.Enabled, r.State = true, state }
	if m.dirProblem() != "" {
		stop(MirrorUnsafe)
		return
	}
	c, p1 := readTarget(m.CertPath)
	k, p2 := readTarget(m.KeyPath)
	if p1 != "" || p2 != "" {
		stop(MirrorUnsafe)
		return
	}
	claimed := r.CertSHA != ""
	mine := claimed && r.ours(c, k)
	if !mine && (c.exists || k.exists || claimed) {
		// Not ours (any more). Only an approval that names exactly what is there now allows a takeover.
		existing := ""
		if c.exists && k.exists {
			if i, err := certstore.Structural(c.bytes, k.bytes); err == nil {
				existing = i.Fingerprint
			}
		}
		if existing == "" || req.TakeoverFingerprint != existing || r.TakenOver == existing {
			if claimed {
				stop(MirrorForeign)
			} else {
				stop(MirrorTakeover)
			}
			return
		}
		r.TakenOver = existing
	}
	if k.exists && k.mode&0o077 != 0 {
		stop(MirrorPermissions)
		return
	}
	if mine && sum(c.bytes) == sum(certPEM) && sum(k.bytes) == sum(keyPEM) {
		r.Enabled, r.State, r.Leaf, r.CertSHA, r.KeySHA, r.PendingCert, r.PendingKey = true, MirrorCurrent, leaf, sum(certPEM), sum(keyPEM), "", ""
		return
	}
	r.Enabled, r.PendingCert, r.PendingKey = true, sum(certPEM), sum(keyPEM)
	if journal() != nil {
		stop(MirrorError)
		return
	}
	if err := m.write(c, k, certPEM, keyPEM); err != nil {
		m.undo(c, k)
		r.PendingCert, r.PendingKey = "", ""
		stop(MirrorError)
		return
	}
	nc, _ := readTarget(m.CertPath)
	nk, _ := readTarget(m.KeyPath)
	if sum(nc.bytes) != sum(certPEM) || sum(nk.bytes) != sum(keyPEM) {
		// Someone else wrote in between. Nothing is put back over what that writer left.
		r.PendingCert, r.PendingKey = "", ""
		stop(MirrorForeign)
		return
	}
	if why := exposed(m.KeyPath); why != "" {
		m.undo(c, k)
		r.PendingCert, r.PendingKey = "", ""
		stop(why)
		return
	}
	r.State, r.Leaf, r.CertSHA, r.KeySHA, r.PendingCert, r.PendingKey = MirrorCurrent, leaf, sum(certPEM), sum(keyPEM), "", ""
}

func (m *Mirror) chown(p string, uid, gid int) error {
	if m.Chown != nil {
		return m.Chown(p, uid, gid)
	}
	return os.Chown(p, uid, gid)
}

// stage writes a synced temporary beside path with the owner of the file it will replace.
func (m *Mirror) stage(path string, b []byte, old target, mode os.FileMode) (string, error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".aa-tmp-") // created 0600
	if err != nil {
		return "", err
	}
	_, e1 := f.Write(b)
	e2 := f.Chmod(mode)
	var e3 error
	if old.exists && (old.uid != os.Geteuid() || old.gid != os.Getegid()) {
		e3 = m.chown(f.Name(), old.uid, old.gid)
	}
	e4 := f.Sync()
	e5 := f.Close()
	if err := errors.Join(e1, e2, e3, e4, e5); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// write replaces the key first and the chain second, both already on disk before the first rename.
func (m *Mirror) write(c, k target, certPEM, keyPEM []byte) error {
	dir := filepath.Dir(m.CertPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	certMode := os.FileMode(0o644)
	if c.exists {
		certMode = c.mode &^ 0o022
	}
	kt, err := m.stage(m.KeyPath, keyPEM, k, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(kt)
	ct, err := m.stage(m.CertPath, certPEM, c, certMode)
	if err != nil {
		return err
	}
	defer os.Remove(ct)
	if err := os.Rename(kt, m.KeyPath); err != nil {
		return err
	}
	if m.afterKey != nil {
		m.afterKey()
	}
	if err := os.Rename(ct, m.CertPath); err != nil {
		return err
	}
	return syncDir(dir)
}

// undo puts back what was there before this write; files that did not exist are removed.
func (m *Mirror) undo(c, k target) {
	for _, f := range []struct {
		path string
		old  target
	}{{m.KeyPath, k}, {m.CertPath, c}} {
		if !f.old.exists {
			_ = os.Remove(f.path)
			continue
		}
		if t, err := m.stage(f.path, f.old.bytes, f.old, f.old.mode); err == nil {
			if os.Rename(t, f.path) != nil {
				_ = os.Remove(t)
			}
		}
	}
	_ = syncDir(filepath.Dir(m.CertPath))
}
