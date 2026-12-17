package unboundadopt

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// backupSources are everything adoption could depend on. Nothing here is changed by an adoption; the backup exists so that the
// operator can always get back to what the host looked like before.
var backupSources = []string{"/etc/unbound", "/var/lib/unbound", "/etc/systemd/system/unbound.service.d", "/etc/default/unbound"}

const (
	backupCap  = 256 << 20
	backupKeep = 5
)

// BackupInfo identifies one verified backup.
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

// makeBackup writes the archive, then reads it back and compares every file hash with the manifest. A backup that does not verify is
// removed and reported as an error: adoption never proceeds on an unverified backup.
//
// The archive is root-only (0600 in a 0700 directory). It is NOT encrypted: it holds the operator's own configuration and, where the
// operator keeps them there, private keys, exactly as they are on the host. This is disclosed in the runbook.
func (e Env) makeBackup(id string) (BackupInfo, error) {
	dir := filepath.Join(e.StateDir, "adopt-backups", id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return BackupInfo{}, err
	}
	fail := func(err error) (BackupInfo, error) {
		_ = os.RemoveAll(dir)
		return BackupInfo{}, fmt.Errorf("backup: %w", err)
	}
	arch := filepath.Join(dir, "backup.tar.gz")
	f, err := os.OpenFile(arch, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fail(err)
	}
	h := sha256.New()
	gz := gzip.NewWriter(io.MultiWriter(f, h))
	tw := tar.NewWriter(gz)
	var man []manifestEntry
	var total int64
	for _, src := range backupSources {
		root := e.fs(src)
		if _, err := os.Lstat(root); err != nil {
			continue
		}
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			name := strings.TrimPrefix(e.unfs(p), "/")
			hdr, err := tar.FileInfoHeader(fi, "")
			if err != nil {
				return err
			}
			hdr.Name = name
			me := manifestEntry{Path: "/" + name, Mode: fmt.Sprintf("%04o", fi.Mode().Perm())}
			switch {
			case fi.Mode()&os.ModeSymlink != 0:
				l, err := os.Readlink(p)
				if err != nil {
					return err
				}
				hdr.Linkname, me.Type, me.Link = l, "symlink", l
				return tw.WriteHeader(hdr)
			case fi.IsDir():
				hdr.Name += "/"
				me.Type = "dir"
				man = append(man, me)
				return tw.WriteHeader(hdr)
			case fi.Mode().IsRegular():
				total += fi.Size()
				if total > backupCap {
					return errors.New("the configuration is larger than the backup limit")
				}
				b, err := os.ReadFile(p)
				if err != nil {
					return err
				}
				hdr.Size = int64(len(b))
				me.Type, me.SHA256 = "file", sha(b)
				man = append(man, me)
				if err := tw.WriteHeader(hdr); err != nil {
					return err
				}
				_, err = tw.Write(b)
				return err
			default:
				return nil // sockets, devices: not configuration
			}
		})
		if err != nil {
			return fail(err)
		}
	}
	for _, c := range []io.Closer{tw, gz, f} {
		if err := c.Close(); err != nil {
			return fail(err)
		}
	}
	sort.Slice(man, func(i, j int) bool { return man[i].Path < man[j].Path })
	info := BackupInfo{ID: id, Path: arch, SHA256: hex.EncodeToString(h.Sum(nil)), Files: len(man), Bytes: total, Created: e.now().UTC().Format("2006-01-02T15:04:05Z")}
	mb, _ := json.MarshalIndent(map[string]any{"backup": info, "entries": man, "encrypted": false}, "", "  ")
	if err := writeAtomic(filepath.Join(dir, "manifest.json"), mb, 0o600); err != nil {
		return fail(err)
	}
	if err := verifyBackup(arch, info.SHA256, man); err != nil {
		return fail(err)
	}
	e.pruneBackups()
	return info, nil
}

func verifyBackup(arch, wantSHA string, man []manifestEntry) error {
	b, err := os.ReadFile(arch)
	if err != nil {
		return err
	}
	if sha(b) != wantSHA {
		return errors.New("the archive does not read back as written")
	}
	f, err := os.Open(arch)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	got := map[string]string{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeReg {
			c, err := io.ReadAll(tr)
			if err != nil {
				return err
			}
			got["/"+hdr.Name] = sha(c)
		}
	}
	for _, m := range man {
		if m.Type == "file" && got[m.Path] != m.SHA256 {
			return fmt.Errorf("%s does not match its recorded hash in the archive", m.Path)
		}
	}
	return nil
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
