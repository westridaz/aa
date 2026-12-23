package certstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// File names inside a generation.
const (
	CertFile = "fullchain.pem"
	KeyFile  = "privkey.pem"
	metaFile = "meta.json"
	liveLink = "live"
)

// Gen is one stored certificate generation.
type Gen struct {
	Name string    `json:"name"`
	Info Info      `json:"info"`
	At   time.Time `json:"promoted_at"`
	// Managed marks a generation delivered by the manager (R6.4.3) rather than taken from the receiver's files.
	Managed bool   `json:"managed,omitempty"`
	Dir     string `json:"-"`
}

// CertPath and KeyPath are the files of this generation.
func (g *Gen) CertPath() string { return filepath.Join(g.Dir, CertFile) }
func (g *Gen) KeyPath() string  { return filepath.Join(g.Dir, KeyFile) }

// Store is a root-only directory of certificate generations with a `live` symlink to the
// current one. Switching the symlink is the single atomic step, so a reader that opens
// <Dir>/live/fullchain.pem always sees one complete, matching generation.
type Store struct {
	Dir  string
	Keep int // generations retained, including live (default 3)
	Now  func() time.Time
}

func (s *Store) keep() int {
	if s.Keep < 2 {
		return 3
	}
	return s.Keep
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// LiveCertPath and LiveKeyPath are stable paths for consumers (AdGuard Home's configuration, the
// gateway's LoadCredential): they never change, only what they resolve to does.
func (s *Store) LiveCertPath() string { return filepath.Join(s.Dir, liveLink, CertFile) }
func (s *Store) LiveKeyPath() string  { return filepath.Join(s.Dir, liveLink, KeyFile) }

// Open creates the directory (0700), tightens a looser mode, removes interrupted temporary
// work, and repairs a damaged live link from the newest intact generation.
func (s *Store) Open() error {
	if s.Dir == "" || !filepath.IsAbs(s.Dir) {
		return errors.New("the certificate store needs an absolute directory")
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(s.Dir, 0o700); err != nil {
		return err
	}
	ents, err := os.ReadDir(s.Dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			_ = os.RemoveAll(filepath.Join(s.Dir, e.Name()))
		}
	}
	if _, err := s.Live(); err != nil {
		if g := s.newestIntact(); g != nil {
			return s.link(g.Name)
		}
	}
	return nil
}

func (s *Store) readGen(name string) (*Gen, error) {
	dir := filepath.Join(s.Dir, name)
	raw, err := os.ReadFile(filepath.Join(dir, metaFile))
	if err != nil {
		return nil, err
	}
	var g Gen
	if err := json.Unmarshal(raw, &g); err != nil {
		return nil, err
	}
	g.Name, g.Dir = name, dir
	c, err := os.ReadFile(g.CertPath())
	if err != nil {
		return nil, err
	}
	k, err := os.ReadFile(g.KeyPath())
	if err != nil {
		return nil, err
	}
	info, err := Structural(c, k)
	if err != nil {
		return nil, err
	}
	if info.Fingerprint != g.Info.Fingerprint {
		return nil, errors.New("the generation does not match its record")
	}
	if g.Info.ChainFP != "" && g.Info.ChainFP != info.ChainFP {
		return nil, errors.New("the generation's chain does not match its record")
	}
	g.Info.ChainFP = info.ChainFP
	return &g, nil
}

// Live returns the generation the live link names, verified intact.
func (s *Store) Live() (*Gen, error) {
	name, err := os.Readlink(filepath.Join(s.Dir, liveLink))
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(name, "gen-") || strings.ContainsAny(name, `/\`) {
		return nil, errors.New("the live link does not name a generation")
	}
	return s.readGen(name)
}

// Generations lists intact generations, oldest first.
func (s *Store) Generations() []*Gen {
	ents, _ := os.ReadDir(s.Dir)
	var out []*Gen
	for _, e := range ents {
		if e.IsDir() && strings.HasPrefix(e.Name(), "gen-") {
			if g, err := s.readGen(e.Name()); err == nil {
				out = append(out, g)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Store) newestIntact() *Gen {
	gs := s.Generations()
	if len(gs) == 0 {
		return nil
	}
	return gs[len(gs)-1]
}

func (s *Store) link(name string) error {
	tmp := filepath.Join(s.Dir, ".tmp-live")
	_ = os.Remove(tmp)
	if err := os.Symlink(name, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(s.Dir, liveLink)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(s.Dir)
}

// Promote stores a validated pair as a new generation and makes it live. Nothing about the
// previous live generation changes until the link switches; any failure before then leaves it
// serving. Older generations beyond Keep are pruned (never the live one).
func (s *Store) Promote(certPEM, keyPEM []byte, info Info) (*Gen, error) {
	return s.promote(certPEM, keyPEM, info, false)
}

// PromoteManaged is Promote for a generation the manager delivered (R6.4.3); the record says so.
func (s *Store) PromoteManaged(certPEM, keyPEM []byte, info Info) (*Gen, error) {
	return s.promote(certPEM, keyPEM, info, true)
}

// Restore makes an earlier intact generation live again and removes the one it replaces, so a generation that failed its
// verification can neither be chosen by a later repair nor push a good one out of the retained set. name "" means there is nothing to
// return to: the live link is removed.
func (s *Store) Restore(name, failed string) error {
	if name == "" {
		if err := os.Remove(filepath.Join(s.Dir, liveLink)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := syncDir(s.Dir); err != nil {
			return err
		}
	} else {
		if !validGenName(name) {
			return errors.New("not a generation name")
		}
		if _, err := s.readGen(name); err != nil {
			return err
		}
		if err := s.link(name); err != nil {
			return err
		}
	}
	if failed != "" && failed != name && validGenName(failed) {
		return os.RemoveAll(filepath.Join(s.Dir, failed))
	}
	return nil
}

func validGenName(name string) bool {
	return strings.HasPrefix(name, "gen-") && !strings.ContainsAny(name, `/\`)
}

var dirLocks sync.Map // store directory -> *sync.Mutex

// Lock is the process-wide lock of this store's directory. A managed delivery holds it from the switch to the end of its
// verification, so the receiver's sync cannot change what is being verified.
func (s *Store) Lock() *sync.Mutex {
	m, _ := dirLocks.LoadOrStore(filepath.Clean(s.Dir), &sync.Mutex{})
	return m.(*sync.Mutex)
}

func (s *Store) promote(certPEM, keyPEM []byte, info Info, managed bool) (*Gen, error) {
	if err := s.Open(); err != nil {
		return nil, err
	}
	stamp := s.now().UTC()
	name := fmt.Sprintf("gen-%019d-%s", stamp.UnixNano(), info.Fingerprint[:8])
	tmp, err := os.MkdirTemp(s.Dir, ".tmp-gen-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	g := Gen{Name: name, Info: info, At: stamp, Managed: managed}
	meta, _ := json.Marshal(g)
	for _, f := range []struct {
		n string
		b []byte
	}{{CertFile, certPEM}, {KeyFile, keyPEM}, {metaFile, meta}} {
		if err := writeSynced(filepath.Join(tmp, f.n), f.b); err != nil {
			return nil, err
		}
	}
	if err := os.Chmod(tmp, 0o700); err != nil {
		return nil, err
	}
	if err := syncDir(tmp); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, filepath.Join(s.Dir, name)); err != nil {
		return nil, err
	}
	if err := syncDir(s.Dir); err != nil {
		return nil, err
	}
	if err := s.link(name); err != nil {
		_ = os.RemoveAll(filepath.Join(s.Dir, name))
		return nil, err
	}
	s.prune(name)
	g.Dir = filepath.Join(s.Dir, name)
	return &g, nil
}

func (s *Store) prune(live string) {
	gs := s.Generations()
	for len(gs) > s.keep() {
		if gs[0].Name != live {
			_ = os.RemoveAll(gs[0].Dir)
		}
		gs = gs[1:]
	}
}

// writeSynced writes a 0600 file and flushes it to disk before returning.
func writeSynced(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
