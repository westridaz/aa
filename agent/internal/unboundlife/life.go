// Package unboundlife is the operator-controlled lifecycle of a managed Unbound (R6.3 C7): checking for updates, updating exactly the Unbound
// packages, releasing the installation, removing the managed fragment and uninstalling. Every one of these is an explicit request with a
// preview whose hash the approval is bound to; none is ever reached from convergence.
//
// What this package will never do: run a general `apt-get upgrade`, touch a held package, change an unattended-upgrades or apt policy file,
// act on an installation it did not install, read or copy a private key, or advertise a package rollback it has not found to be available.
package unboundlife

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/roles/unbound"
)

var (
	// ErrRefused is a request that is not allowed or not possible right now; nothing was changed.
	ErrRefused = errors.New("refused")
	// ErrStale is an approval that no longer matches what the host would do now; nothing was changed.
	ErrStale = errors.New("stale")
	// ErrNotFound is an unknown operation.
	ErrNotFound = errors.New("not found")
)

func refuse(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrRefused, fmt.Sprintf(format, a...))
}

// Kinds of request.
const (
	KindCheck        = "check"
	KindUpdate       = "update"
	KindRelease      = "release"
	KindRemoveConfig = "remove_config"
	KindUninstall    = "uninstall"
)

// ConfirmUninstall is what the operator types to approve an uninstall.
const ConfirmUninstall = "uninstall unbound"

// family is the only set of packages this package will ever upgrade or remove.
var family = regexp.MustCompile(`^(unbound|unbound-anchor|dns-root-data|libunbound[0-9a-z.+-]*)$`)

// IsFamily says whether a package belongs to the Unbound set.
func IsFamily(name string) bool { return family.MatchString(name) }

// Verification is the outcome of the fresh, full verification of the managed installation (the same checks the installation uses).
type Verification struct {
	Ready  bool   `json:"ready"`
	Detail string `json:"detail"`
}

// Env is everything the lifecycle depends on, so tests run it against a prepared directory and scripted commands.
type Env struct {
	Root     string // prefixed to every path (tests)
	R        execx.Runner
	StateDir string // the Unbound state directory; the installation record lives here
	Now      func() time.Time
	Sleep    func(time.Duration)
	// Verify runs the full fresh verification. nil means it cannot be run, and every action that needs it is refused.
	Verify func(ctx context.Context) Verification
	// SpecEnabled says whether the manager's desired state still asks for a managed Unbound. Nil means unknown, which is treated as enabled.
	SpecEnabled func() bool
	// Window is how long a restarted Unbound is given to verify; Poll is the interval.
	Window, Poll time.Duration
}

func (e Env) fs(p string) string {
	if e.Root == "" || e.Root == "/" {
		return p
	}
	return filepath.Join(e.Root, p)
}

func (e Env) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e Env) sleep(d time.Duration) {
	if e.Sleep != nil {
		e.Sleep(d)
		return
	}
	time.Sleep(d)
}

func (e Env) window() time.Duration {
	if e.Window > 0 {
		return e.Window
	}
	return 60 * time.Second
}

func (e Env) poll() time.Duration {
	if e.Poll > 0 {
		return e.Poll
	}
	return 3 * time.Second
}

// run runs one command and returns stdout even on failure (some tools print results and exit non-zero).
func (e Env) run(ctx context.Context, name string, args ...string) (string, error) {
	out, errb, err := e.R.Run(ctx, name, args...)
	if err != nil {
		return string(out), fmt.Errorf("%s: %v %s", name, err, firstLine(strings.TrimSpace(string(errb))))
	}
	return string(out), nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// aptSafe are the options every apt-get run here carries: non-interactive, no unauthenticated or insecure-repository fallbacks, existing
// configuration files kept when dpkg would otherwise ask.
var aptSafe = []string{"-o", "DPkg::Lock::Timeout=120", "-o", "Dpkg::Options::=--force-confold", "-o", "APT::Get::AllowUnauthenticated=false",
	"-o", "Acquire::AllowInsecureRepositories=false", "-o", "Dpkg::Use-Pty=0"}

func (e Env) apt(ctx context.Context, args ...string) (string, error) {
	base := append([]string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=a", "apt-get"}, aptSafe...)
	return e.run(ctx, "env", append(base, args...)...)
}

// aptIn runs apt-get with a working directory (apt-get download writes into it).
func (e Env) aptIn(ctx context.Context, dir string, args ...string) (string, error) {
	base := append([]string{"-C", dir, "DEBIAN_FRONTEND=noninteractive", "apt-get"}, aptSafe...)
	return e.run(ctx, "env", append(base, args...)...)
}

// ---- facts ---------------------------------------------------------------------------------------------------------------------

// Source is one place a version can be fetched from.
type Source struct {
	Suite    string `json:"suite"`
	Security bool   `json:"security"`
}

// Version is one entry of the apt version table of a package.
type Version struct {
	Version string   `json:"version"`
	Sources []Source `json:"sources"`
}

// Pkg is the state of one Unbound-family package.
type Pkg struct {
	Name      string    `json:"name"`
	Installed string    `json:"installed"`
	Candidate string    `json:"candidate"`
	Held      bool      `json:"held"`
	Security  bool      `json:"security"`
	Versions  []Version `json:"versions,omitempty"`
}

// NeedsUpdate is true when apt offers a different version than the installed one.
func (p Pkg) NeedsUpdate() bool {
	return p.Installed != "" && p.Candidate != "" && p.Candidate != "(none)" && p.Candidate != p.Installed
}

// fetchable says whether version v can still be fetched from an archive (it is more than the dpkg status entry).
func (p Pkg) fetchable(v string) bool {
	for _, x := range p.Versions {
		if x.Version == v && len(x.Sources) > 0 {
			return true
		}
	}
	return false
}

// Policy is what the host's own update policy says, reported and fingerprinted. This package never writes any of it.
type Policy struct {
	Held                []string          `json:"held"`
	UnattendedInstalled bool              `json:"unattended_upgrades_installed"`
	UnattendedEnabled   string            `json:"unattended_upgrades_unit"` // enabled | disabled | unknown
	Periodic            map[string]string `json:"apt_periodic"`
	Digest              string            `json:"digest"`
}

// Facts is a read-only observation of the installation and the package state.
type Facts struct {
	Managed        bool   `json:"managed"`
	Phase          string `json:"phase,omitempty"`
	Packages       []Pkg  `json:"packages"`
	Policy         Policy `json:"policy"`
	IndexCheckedAt string `json:"index_checked_at,omitempty"`
	DpkgBusy       string `json:"dpkg_busy,omitempty"`
	ConfigDigest   string `json:"config_digest"`
	Port           int    `json:"port,omitempty"`
	// Unclean lists Unbound-family packages that are present but not cleanly installed (half-configured, unpacked, half-installed, error flag).
	Unclean []string `json:"unclean_packages"`
}

func sum(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (e Env) readDirFiles(dir string, only func(string) bool) []string {
	ents, err := os.ReadDir(e.fs(dir))
	if err != nil {
		return nil
	}
	var names []string
	for _, de := range ents {
		if de.IsDir() || (only != nil && !only(de.Name())) {
			continue
		}
		names = append(names, de.Name())
	}
	sort.Strings(names)
	return names
}

// configFiles are the text files this package backs up, fingerprints and restores. Certificate material (the DoT copies, any *.key or *.pem) is not
// among them: a private key is never read here.
func (e Env) configFiles() []string {
	files := []string{unbound.MainConf}
	for _, n := range e.readDirFiles(unbound.ConfDir, func(n string) bool { return strings.HasSuffix(n, ".conf") }) {
		files = append(files, unbound.ConfDir+"/"+n)
	}
	return files
}

func (e Env) configDigest() string {
	var parts []string
	for _, f := range e.configFiles() {
		b, err := os.ReadFile(e.fs(f))
		if err != nil {
			parts = append(parts, f, "unreadable")
			continue
		}
		parts = append(parts, f, string(b))
	}
	return sum(parts...)
}

func (e Env) policyDigest(held []string) string {
	var parts []string
	add := func(dir string, only func(string) bool) {
		for _, n := range e.readDirFiles(dir, only) {
			b, _ := os.ReadFile(e.fs(dir + "/" + n))
			parts = append(parts, dir+"/"+n, string(b))
		}
	}
	add("/etc/apt/apt.conf.d", nil)
	add("/etc/apt/preferences.d", nil)
	add("/etc/apt/sources.list.d", nil)
	for _, f := range []string{"/etc/apt/preferences", "/etc/apt/sources.list"} {
		if b, err := os.ReadFile(e.fs(f)); err == nil {
			parts = append(parts, f, string(b))
		}
	}
	sort.Strings(held)
	parts = append(parts, "held", strings.Join(held, ","))
	return sum(parts...)
}

var periodicRe = regexp.MustCompile(`^\s*(APT::Periodic::[A-Za-z-]+)\s+"([^"]*)"`)

func (e Env) policy(ctx context.Context) Policy {
	p := Policy{Held: []string{}, Periodic: map[string]string{}, UnattendedEnabled: "unknown"}
	if out, err := e.run(ctx, "apt-mark", "showhold"); err == nil {
		for _, l := range strings.Fields(out) {
			p.Held = append(p.Held, l)
		}
	}
	sort.Strings(p.Held)
	if out, _ := e.run(ctx, "dpkg-query", "-W", "-f", "${db:Status-Abbrev}", "unattended-upgrades"); presentAbbrev(out) {
		p.UnattendedInstalled = true
		out, _ := e.run(ctx, "systemctl", "is-enabled", "unattended-upgrades")
		switch s := strings.TrimSpace(out); {
		case s == "enabled":
			p.UnattendedEnabled = "enabled"
		case s == "disabled" || s == "masked":
			p.UnattendedEnabled = "disabled"
		}
	}
	for _, n := range e.readDirFiles("/etc/apt/apt.conf.d", func(n string) bool { return strings.Contains(n, "auto-upgrades") || strings.Contains(n, "unattended") }) {
		b, _ := os.ReadFile(e.fs("/etc/apt/apt.conf.d/" + n))
		for _, l := range strings.Split(string(b), "\n") {
			if m := periodicRe.FindStringSubmatch(l); m != nil {
				p.Periodic[m[1]] = m[2]
			}
		}
	}
	p.Digest = e.policyDigest(append([]string(nil), p.Held...))
	return p
}

var (
	verLineRe = regexp.MustCompile(`^\s*(\*\*\*)?\s*(\S+)\s+(-?\d+)\s*$`)
	srcPrioRe = regexp.MustCompile(`^-?\d+$`)
)

// ParsePolicy reads `apt-cache policy <pkg>`.
func ParsePolicy(name, out string) Pkg {
	p := Pkg{Name: name}
	var cur *Version
	inTable := false
	for _, l := range strings.Split(out, "\n") {
		t := strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(t, "Installed:"):
			if v := strings.TrimSpace(strings.TrimPrefix(t, "Installed:")); v != "(none)" {
				p.Installed = v
			}
		case strings.HasPrefix(t, "Candidate:"):
			if v := strings.TrimSpace(strings.TrimPrefix(t, "Candidate:")); v != "(none)" {
				p.Candidate = v
			}
		case strings.HasPrefix(t, "Version table:"):
			inTable = true
		case inTable:
			if m := verLineRe.FindStringSubmatch(l); m != nil && !strings.Contains(m[2], "/") && !strings.HasPrefix(m[2], "http") {
				p.Versions = append(p.Versions, Version{Version: m[2]})
				cur = &p.Versions[len(p.Versions)-1]
				continue
			}
			// A source line is "<priority> <url> [<suite>[/<component>]] [<arch>] Packages"; a flat repository prints only "<url> ./ Packages". The line for the
			// dpkg status file is not a source an archive offers.
			if fs := strings.Fields(t); cur != nil && len(fs) >= 4 && fs[len(fs)-1] == "Packages" && srcPrioRe.MatchString(fs[0]) {
				suite := fs[2]
				if i := strings.IndexByte(suite, '/'); i >= 0 {
					suite = suite[:i]
				}
				cur.Sources = append(cur.Sources, Source{Suite: suite, Security: strings.Contains(suite, "-security") || strings.HasSuffix(suite, "/updates")})
			}
		}
	}
	for _, v := range p.Versions {
		if v.Version == p.Candidate {
			for _, s := range v.Sources {
				if s.Security {
					p.Security = true
				}
			}
		}
	}
	return p
}

// familyStates reads the dpkg state of the Unbound family: the packages that are PRESENT (in whatever state), and which of them are not clean.
func (e Env) familyStates(ctx context.Context) (present, unclean []string) {
	out, _ := e.run(ctx, "dpkg-query", "-W", "-f", "${Package}\t${db:Status-Abbrev}\n", "unbound", "unbound-anchor", "dns-root-data", "libunbound*")
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Split(ln, "\t")
		if len(f) != 2 || !IsFamily(f[0]) {
			continue
		}
		st, ok := parseAbbrev(f[1])
		if !ok {
			unclean = append(unclean, f[0]+" (unreadable dpkg status)")
			present = append(present, f[0])
			continue
		}
		if !st.Present() {
			continue
		}
		present = append(present, f[0])
		if !st.Clean() {
			unclean = append(unclean, f[0]+" ("+dpkgStateText(st)+")")
		}
	}
	sort.Strings(present)
	sort.Strings(unclean)
	return present, unclean
}

func dpkgStateText(s PkgState) string {
	switch s.Status {
	case 'F':
		return "half-configured"
	case 'U':
		return "unpacked, not configured"
	case 'H':
		return "half-installed"
	case 'W', 't':
		return "triggers not processed"
	}
	if s.Flag != ' ' && s.Flag != 0 {
		return "dpkg error flag " + string(s.Flag)
	}
	return "state " + s.String()
}

func (e Env) dpkgBusy() string {
	for _, lock := range []string{"/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock"} {
		if _, err := os.Stat(e.fs(lock)); err != nil {
			continue
		}
		if out, err := e.run(context.Background(), "fuser", lock); err == nil && strings.TrimSpace(out) != "" {
			return lock
		}
	}
	return ""
}

// Facts observes the installation and the package state. It writes nothing and runs no apt-get.
func (e Env) Facts(ctx context.Context) Facts {
	f := Facts{Packages: []Pkg{}}
	if rec, err := unbound.LoadRecord(e.StateDir); err == nil && rec != nil {
		f.Phase = rec.Phase
		f.Managed = rec.Phase == unbound.PhaseReady
		f.Port = rec.Settings.Port
	}
	f.Policy = e.policy(ctx)
	held := map[string]bool{}
	for _, h := range f.Policy.Held {
		held[h] = true
	}
	var present []string
	present, f.Unclean = e.familyStates(ctx)
	if f.Unclean == nil {
		f.Unclean = []string{}
	}
	for _, n := range present {
		out, _ := e.run(ctx, "apt-cache", "policy", n)
		p := ParsePolicy(n, out)
		p.Held = held[n]
		f.Packages = append(f.Packages, p)
	}
	if st, err := os.Stat(e.fs("/var/lib/apt/lists")); err == nil {
		f.IndexCheckedAt = st.ModTime().UTC().Format(time.RFC3339)
	}
	f.DpkgBusy = e.dpkgBusy()
	f.ConfigDigest = e.configDigest()
	return f
}

func presentAbbrev(out string) bool {
	st, ok := parseAbbrev(strings.TrimRight(out, "\n"))
	return ok && st.Present()
}
