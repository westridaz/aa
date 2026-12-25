// Package imp is the standalone certificate importer (R6.4.5, confined to an account and a root of its own since R6.4.6). It reads one certificate and its private key from files somebody else keeps
// (NPMplus, or the copy an existing synchronisation makes), and pushes them to AdGuard Admin when they changed. It reads those files and
// nothing else, writes only its own state, and never prints a key, a token or a certificate.
package imp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Where things are. Everything carries the importer's own name, so nothing collides with another synchronisation on the same host.
const (
	Name       = "adguard-admin-cert-importer"
	ConfigDir  = "/etc/" + Name
	ConfigFile = ConfigDir + "/config.json"
	TokenFile  = ConfigDir + "/token"
	StateDir   = "/var/lib/" + Name
	BinaryPath = "/usr/local/bin/" + Name
	UnitDir    = "/etc/systemd/system"
)

const maxFile = 64 * 1024

// Config holds no secret: the token is in a file of its own.
type Config struct {
	ManagerURL  string `json:"manager_url"`               // https://host[:port]
	ManagerAddr string `json:"manager_address,omitempty"` // the one address the installed service can reach; setup looks it up
	SourceID    int    `json:"source_id"`                 // the import source in AdGuard Admin
	Certificate string `json:"certificate"`               // full chain, leaf first
	PrivateKey  string `json:"private_key"`               //
	ManagerCA   string `json:"manager_ca,omitempty"`      // PEM file with the CA of the manager's own certificate; empty is the system's roots
	TokenFile   string `json:"token_file,omitempty"`      // default ConfigDir/token
	IntervalMin int    `json:"interval_minutes"`          // default 15
	Attempts    int    `json:"attempts,omitempty"`        // per run, default 4
	TimeoutS    int    `json:"timeout_seconds,omitempty"` // per request, default 20
}

// Check fills the defaults in and refuses what cannot work or is not safe.
func (c *Config) Check() error {
	if c.TokenFile == "" {
		c.TokenFile = TokenFile
	}
	if c.IntervalMin == 0 {
		c.IntervalMin = 15
	}
	if c.Attempts == 0 {
		c.Attempts = 4
	}
	if c.TimeoutS == 0 {
		c.TimeoutS = 20
	}
	u, err := url.Parse(c.ManagerURL)
	switch {
	case err != nil || u.Host == "":
		return errors.New("manager_url is not a URL")
	case u.Scheme != "https":
		return errors.New("manager_url must be https")
	case u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "":
		return errors.New("manager_url must be only https://host or https://host:port")
	case c.SourceID < 1:
		return errors.New("source_id must be the number of the import source")
	case c.IntervalMin < 1 || c.IntervalMin > 24*60:
		return errors.New("interval_minutes must be 1 to 1440")
	case c.Attempts < 1 || c.Attempts > 8:
		return errors.New("attempts must be 1 to 8")
	case c.TimeoutS < 2 || c.TimeoutS > 60:
		return errors.New("timeout_seconds must be 2 to 60")
	}
	c.ManagerURL = "https://" + u.Host
	if c.ManagerAddr != "" {
		if a, err := netip.ParseAddr(c.ManagerAddr); err != nil || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() || a.Is4In6() {
			return errors.New("manager_address must be one IP address")
		}
	}
	for what, p := range map[string]string{"certificate": c.Certificate, "private_key": c.PrivateKey, "token_file": c.TokenFile, "manager_ca": c.ManagerCA} {
		if p == "" && what == "manager_ca" {
			continue
		}
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsAny(p, "\r\n\x00") {
			return fmt.Errorf("%s must be a clean absolute path", what)
		}
	}
	if c.Certificate == c.PrivateKey {
		return errors.New("certificate and private_key are the same file")
	}
	return nil
}

// Load reads the configuration. An unknown field is an error: a misspelt setting must not be ignored.
func Load(path string) (Config, error) {
	var c Config
	b, err := os.ReadFile(path)
	if err != nil {
		return c, errors.New("the configuration cannot be read: " + plain(err))
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, errors.New("the configuration is not valid: " + err.Error())
	}
	return c, c.Check()
}

// plain is an error without the operation and path wrapping, for messages that name the file themselves.
func plain(err error) string {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

// ReadToken reads the import token. A token file other accounts can read is refused.
func ReadToken(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", errors.New("the token file cannot be read: " + plain(err))
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		return "", errors.New("the token file must be a regular file only its owner can read (mode 0600)")
	}
	b, err := readLimited(path, 4096)
	if err != nil {
		return "", errors.New("the token file cannot be read: " + plain(err))
	}
	return cleanToken(string(b))
}

func cleanToken(s string) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) < 20 || len(s) > 512 {
		return "", errors.New("the token is not complete")
	}
	for _, r := range s {
		if r <= ' ' || r > '~' {
			return "", errors.New("the token holds characters a token never has")
		}
	}
	return s, nil
}

// WriteToken stores a token, private from the first byte on.
func WriteToken(path, token string) error {
	t, err := cleanToken(token)
	if err != nil {
		return err
	}
	return writeAtomic(path, []byte(t+"\n"), 0o600)
}

func writeAtomic(path string, b []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(mode); err == nil {
		if _, err = f.Write(b); err == nil {
			err = f.Sync()
		}
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// Interval is how often the timer starts a run.
func (c Config) Interval() time.Duration { return time.Duration(c.IntervalMin) * time.Minute }
