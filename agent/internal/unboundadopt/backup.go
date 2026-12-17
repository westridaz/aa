package unboundadopt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// The rollback record ("backup").
//
// Adoption changes exactly one file: the agent's own fragment. So the rollback record holds only what is needed to put that one file
// back (its previous content, which is only ever agent-written, allow-listed options and is never secret) plus a manifest of the
// operator's files as they were: path, type, mode and SHA-256. It never holds the CONTENT of any operator file, so no private key
// (local-ca.key, unbound.key, ...) is ever copied, encrypted or not. The manifest proves, before and after the change and again at
// rollback, that every operator file is still byte-for-byte what it was; if one is not, rollback refuses to guess.
//
// backupSources are the places whose files are recorded in the manifest. /var/lib/unbound is deliberately not one of them: it is the
// daemon's own runtime state (root.key is rewritten by Unbound itself), which no adoption touches and which changes by itself.
var backupSources = []string{"/etc/unbound", "/etc/systemd/system/unbound.service.d", "/etc/default/unbound"}

const (
	backupKeep = 5
)

// BackupInfo identifies one verified rollback record. Files is the number of manifest entries; Bytes the size of the saved fragment.
type BackupInfo struct {
	ID      string `json:"id"`
	Path    string `json:"path"`
	SHA256  string `json:"sha256"`
	Files   int    `json:"files"`
	Bytes   int64  `json:"bytes"`
	Created string `json:"created"`
}

type manifestEntry struct {
	Path   string `json:"path"`
	Type   string `json:"type"`
	Mode   string `json:"mode"`
	SHA256 string `json:"sha256,omitempty"`
	Link   string `json:"link,omitempty"`
}

type manifest struct {
	Format          string          `json:"format"`
	Contents        string          `json:"contents"`
	Created         string          `json:"created"`
	FragmentExisted bool            `json:"fragment_existed"`
	FragmentSHA256  string          `json:"fragment_sha256,omitempty"`
	Entries         []manifestEntry `json:"entries"`
}

const fragmentBeforeName = "fragment.before"

// snapshot lists the operator's files (never the agent's own fragment) with their hashes. File contents are read only to hash them.
func (e Env) snapshot() ([]manifestEntry, error) {
	var man []manifestEntry
	for _, src := range backupSources {
		root := e.fs(src)
		if _, err := os.Lstat(root); err != nil {
			continue
		}
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			if e.unfs(p) == FragmentPath {
				return nil
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			me := manifestEntry{Path: e.unfs(p), Mode: fmt.Sprintf("%04o", fi.Mode().Perm())}
			switch {
			case fi.Mode()&os.ModeSymlink != 0:
				l, err := os.Readlink(p)
				if err != nil {
					return err
				}
				me.Type, me.Link = "symlink", l
			case fi.IsDir():
				me.Type = "dir"
			case fi.Mode().IsRegular():
				b, err := os.ReadFile(p)
				if err != nil {
					return err
				}
				me.Type, me.SHA256 = "file", sha(b)
			default:
				return nil // sockets, devices: not configuration
			}
			man = append(man, me)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Slice(man, func(i, j int) bool { return man[i].Path < man[j].Path })
	return man, nil
}

// makeBackup writes the rollback record (mode 0600 in a 0700 directory), reads it back and verifies it. A record that does not verify is
// removed and reported as an error: adoption never proceeds without one. `frag` is the agent's fragment as it is now (had=false: none).
func (e Env) makeBackup(id string, frag []byte, had bool) (BackupInfo, error) {
	dir := filepath.Join(e.StateDir, "adopt-backups", id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return BackupInfo{}, err
	}
	fail := func(err error) (BackupInfo, error) {
		_ = os.RemoveAll(dir)
		return BackupInfo{}, fmt.Errorf("backup: %w", err)
	}
	ents, err := e.snapshot()
	if err != nil {
		return fail(err)
	}
	m := manifest{Format: "adopt-rollback-record/1", Contents: "hashes of the operator's files only; no operator file content and no key material", Created: e.now().UTC().Format("2006-01-02T15:04:05Z"),
		FragmentExisted: had, Entries: ents}
	if had {
		m.FragmentSHA256 = sha(frag)
		if err := writeAtomic(filepath.Join(dir, fragmentBeforeName), frag, 0o600); err != nil {
			return fail(err)
		}
	}
	mb, _ := json.MarshalIndent(m, "", "  ")
	path := filepath.Join(dir, "manifest.json")
	if err := writeAtomic(path, mb, 0o600); err != nil {
		return fail(err)
	}
	info := BackupInfo{ID: id, Path: path, SHA256: sha(mb), Files: len(ents), Bytes: int64(len(frag)), Created: m.Created}
	if err := verifyBackup(path, info.SHA256); err != nil {
		return fail(err)
	}
	e.pruneBackups()
	return info, nil
}

// readBackup returns the verified manifest and the saved fragment. Anything that does not read back exactly as written is an error.
func readBackup(path, wantSHA string) (manifest, []byte, error) {
	var m manifest
	b, err := os.ReadFile(path)
	if err != nil {
		return m, nil, err
	}
	if sha(b) != wantSHA {
		return m, nil, errors.New("the rollback record does not read back as written")
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return m, nil, err
	}
	if !m.FragmentExisted {
		return m, nil, nil
	}
	f, err := os.ReadFile(filepath.Join(filepath.Dir(path), fragmentBeforeName))
	if err != nil {
		return m, nil, err
	}
	if sha(f) != m.FragmentSHA256 {
		return m, nil, errors.New("the saved fragment does not match its recorded hash")
	}
	return m, f, nil
}

func verifyBackup(path, wantSHA string) error {
	_, _, err := readBackup(path, wantSHA)
	return err
}

// operatorDiff compares the operator's files now with a manifest and lists every difference (changed, missing or new).
func (e Env) operatorDiff(m manifest) []string {
	now, err := e.snapshot()
	if err != nil {
		return []string{"the operator's files could not be read: " + err.Error()}
	}
	idx := map[string]manifestEntry{}
	for _, x := range now {
		idx[x.Path] = x
	}
	var out []string
	for _, w := range m.Entries {
		g, ok := idx[w.Path]
		switch {
		case !ok:
			out = append(out, w.Path+" is missing")
		case g != w:
			out = append(out, w.Path+" changed")
		}
		delete(idx, w.Path)
	}
	for p := range idx {
		out = append(out, p+" is new")
	}
	sort.Strings(out)
	return out
}

// restoreFromBackup puts the fragment back as the rollback record says (removed when there was none). The fragment is the agent's own
// file, so putting it back is safe even if an operator file changed meanwhile; any difference from the record is returned as a note so
// that it is reported, never silently ignored.
func (e Env) restoreFromBackup(ctx context.Context, bk BackupInfo, b before, ignore map[string]bool) (note string, err error) {
	m, frag, err := readBackup(bk.Path, bk.SHA256)
	if err != nil {
		return "", err
	}
	if d := e.operatorDiff(m); len(d) > 0 {
		note = "the operator's files differ from the rollback record: " + strings.Join(d, ", ")
	}
	if m.FragmentExisted {
		if err := writeAtomic(e.lkgPath(), frag, 0o600); err != nil {
			return note, err
		}
	}
	return note, e.restoreFragment(ctx, LKG{Exists: m.FragmentExisted, SHA256: m.FragmentSHA256}, b, ignore)
}

func (e Env) pruneBackups() {
	root := filepath.Join(e.StateDir, "adopt-backups")
	ents, err := os.ReadDir(root)
	if err != nil {
		return
	}
	var names []string
	for _, d := range ents {
		if d.IsDir() {
			names = append(names, d.Name())
		}
	}
	sort.Strings(names)
	for len(names) > backupKeep {
		_ = os.RemoveAll(filepath.Join(root, names[0]))
		names = names[1:]
	}
}
