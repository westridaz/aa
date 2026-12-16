package unbounddisc

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Budget is the whole discovery's deadline. What is not finished by then is marked truncated, never retried in the background.
const Budget = 25 * time.Second

// Env is everything discovery depends on, so that tests can run it against a prepared directory and scripted commands.
type Env struct {
	// Root is prefixed to every file path; empty means the real file system. Reported paths never include it.
	Root string
	Run  Checked
	Now  func() time.Time
	// Arch is the CPU architecture to report.
	Arch string
	// Dial opens the TLS probe's TCP connection. It is only ever called for a loopback address.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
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

// Discover observes the host. It never returns an error: a failed step becomes a fact in the observation.
func Discover(ctx context.Context, env Env) Observation {
	ctx, cancel := context.WithTimeout(ctx, Budget)
	defer cancel()
	o := Observation{SchemaVersion: SchemaVersion, ObservedAt: env.now().UTC().Format(time.RFC3339)}
	o.Host = readHost(env)
	o.Host.Arch = env.Arch
	o.Package = readPackage(ctx, env)
	o.Service = readService(ctx, env, "unbound")
	o.Config = readConfig(ctx, env)
	o.Settings = deriveSettings(env, o.Config)
	o.Listeners = readListeners(ctx, env, o.Settings)
	o.Control = readControl(ctx, env, o)
	o.Certificates = readCertificates(ctx, env, o)
	o.System = readSystem(ctx, env)
	o.Settings.DNSSEC.ValidatorModule = "unknown"
	if o.Control.Reachable {
		o.Settings.DNSSEC.ValidatorModule = "absent"
		for _, m := range o.Control.Modules {
			if m == "validator" {
				o.Settings.DNSSEC.ValidatorModule = "present"
			}
		}
	}
	classify(&o)
	deriveChecks(&o)
	deriveConflicts(&o)
	if ctx.Err() != nil {
		o.Truncated = true
	}
	o.DiscoveryHash = Hash(o)
	return o
}

// ---- host ------------------------------------------------------------------ //

func readHost(env Env) Host {
	h := Host{}
	f, err := os.Open(env.fs("/etc/os-release"))
	if err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		n := 0
		for sc.Scan() && n < 60 {
			n++
			k, v, ok := strings.Cut(sc.Text(), "=")
			if !ok {
				continue
			}
			v = strings.Trim(strings.TrimSpace(v), `"'`)
			switch k {
			case "ID":
				h.OSID = bound(v, 40)
			case "VERSION_ID":
				h.VersionID = bound(v, 40)
			case "VERSION_CODENAME":
				h.Codename = bound(v, 40)
			case "PRETTY_NAME":
				h.PrettyName = bound(v, 80)
			}
		}
	}
	if st, err := os.Stat(env.fs("/run/systemd/system")); err == nil && st.IsDir() {
		h.Systemd = true
	}
	return h
}

func bound(s string, n int) string {
	s = strings.ToValidUTF8(s, "?")
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ---- package --------------------------------------------------------------- //

var upstreamVersion = regexp.MustCompile(`^(?:\d+:)?(\d+(?:\.\d+)*)`)

var binaryCandidates = []string{"/usr/sbin/unbound", "/usr/local/sbin/unbound", "/usr/bin/unbound", "/sbin/unbound"}

func readPackage(ctx context.Context, env Env) Package {
	p := Package{Source: "none", Packages: []PackageEntry{}}
	args := append([]string{"-W", "-f", PackageFormat}, PackagePatterns...)
	out, _, _ := env.Run.Run(ctx, "dpkg-query", args...)
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(line, "\t")
		if len(f) < 3 {
			continue
		}
		status := strings.TrimSpace(f[2])
		if !strings.HasPrefix(status, "ii") {
			continue
		}
		p.Packages = append(p.Packages, PackageEntry{Name: bound(f[0], 60), Version: bound(f[1], 80), Status: bound(status, 8)})
	}
	sort.Slice(p.Packages, func(i, j int) bool { return p.Packages[i].Name < p.Packages[j].Name })
	for _, c := range binaryCandidates {
		if st, err := os.Stat(env.fs(c)); err == nil && st.Mode().IsRegular() {
			p.BinaryPath = c
			break
		}
	}
	var main *PackageEntry
	for i := range p.Packages {
		if p.Packages[i].Name == "unbound" {
			main = &p.Packages[i]
		}
	}
	if main != nil {
		p.Version = main.Version
		if m := upstreamVersion.FindStringSubmatch(main.Version); m != nil {
			p.Version = m[1]
		}
	}
	switch {
	case main != nil && p.BinaryPath == "/usr/sbin/unbound":
		// The package owns the binary only if dpkg says so; a package of that name plus a hand-built binary is not a package install.
		out, _, err := env.Run.Run(ctx, "dpkg", "-S", "/usr/sbin/unbound")
		if err == nil && strings.HasPrefix(strings.TrimSpace(out), "unbound") {
			p.Source = "distribution_package"
		} else if err != nil && env.Root != "" {
			p.Source = "distribution_package"
		} else {
			p.Source = "binary_without_package"
		}
	case p.BinaryPath != "":
		p.Source = "binary_without_package"
	}
	return p
}

// ---- service --------------------------------------------------------------- //

func readService(ctx context.Context, env Env, unit string) Service {
	s := Service{Unit: unit, DropIns: []string{}}
	args := []string{"show", unit}
	for _, p := range []string{"ActiveState", "SubState", "UnitFileState", "MainPID", "ActiveEnterTimestamp", "FragmentPath", "DropInPaths", "User"} {
		args = append(args, "-p", p)
	}
	out, _, err := env.Run.Run(ctx, "systemctl", args...)
	if err != nil && out == "" {
		s.ActiveState = "unknown"
		return s
	}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = bound(strings.TrimSpace(v), 300)
		switch k {
		case "ActiveState":
			s.ActiveState = v
		case "SubState":
			s.SubState = v
		case "UnitFileState":
			s.UnitFileState = v
		case "MainPID":
			s.MainPID, _ = strconv.Atoi(v)
		case "ActiveEnterTimestamp":
			s.ActiveEnterTimestamp = v
		case "FragmentPath":
			s.FragmentPath = v
		case "DropInPaths":
			for _, d := range strings.Fields(v) {
				if len(s.DropIns) < 20 {
					s.DropIns = append(s.DropIns, d)
				}
			}
		case "User":
			s.User = v
		}
	}
	return s
}

// ---- file facts ------------------------------------------------------------- //

var (
	idCache = map[string]string{}
)

func ownerName(uid uint32) string {
	k := "u" + strconv.Itoa(int(uid))
	if v, ok := idCache[k]; ok {
		return v
	}
	n := strconv.Itoa(int(uid))
	if u, err := user.LookupId(n); err == nil {
		n = u.Username
	}
	idCache[k] = n
	return n
}

func groupName(gid uint32) string {
	k := "g" + strconv.Itoa(int(gid))
	if v, ok := idCache[k]; ok {
		return v
	}
	n := strconv.Itoa(int(gid))
	if g, err := user.LookupGroupId(n); err == nil {
		n = g.Name
	}
	idCache[k] = n
	return n
}

func modeString(m os.FileMode) string { return fmt.Sprintf("%04o", uint32(m.Perm())|specialBits(m)) }

func specialBits(m os.FileMode) uint32 {
	var b uint32
	if m&os.ModeSetuid != 0 {
		b |= 04000
	}
	if m&os.ModeSetgid != 0 {
		b |= 02000
	}
	if m&os.ModeSticky != 0 {
		b |= 01000
	}
	return b
}

// pathFact is stat only: it never opens the file.
func pathFact(env Env, p string) PathFact {
	f := PathFact{Path: p}
	if p == "" {
		return f
	}
	li, err := os.Lstat(env.fs(p))
	if err != nil {
		return f
	}
	f.Exists = true
	f.Symlink = li.Mode()&os.ModeSymlink != 0
	st, err := os.Stat(env.fs(p))
	if err != nil {
		f.Exists = false
		return f
	}
	f.Mode = modeString(st.Mode())
	f.Size = st.Size()
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		f.Owner, f.Group = ownerName(sys.Uid), groupName(sys.Gid)
		f.Writable = usableBy(sys, st.Mode(), "unbound", false)
	}
	return f
}

// account looks a user up for the permission arithmetic below; tests replace it.
var account = func(name string) (uid string, gids []string, ok bool) {
	u, err := user.Lookup(name)
	if err != nil {
		return "", nil, false
	}
	g, _ := u.GroupIds()
	return u.Uid, g, true
}

// usableBy answers, from owner, group and mode only, whether `name` can read (or write) the file. It is metadata arithmetic: the
// file is not opened and ACLs are not consulted, so it is a statement about the unix permissions, not a guarantee.
func usableBy(sys *syscall.Stat_t, mode os.FileMode, name string, read bool) bool {
	bit := os.FileMode(0o2)
	gbit, obit := os.FileMode(0o20), os.FileMode(0o200)
	if read {
		bit, gbit, obit = 0o4, 0o40, 0o400
	}
	uid, gids, ok := account(name)
	if !ok {
		return mode&bit != 0
	}
	if uid == strconv.Itoa(int(sys.Uid)) {
		return mode&obit != 0
	}
	for _, g := range gids {
		if g == strconv.Itoa(int(sys.Gid)) {
			return mode&gbit != 0
		}
	}
	return mode&bit != 0
}

// ---- hash ------------------------------------------------------------------- //

// Hash is the discovery hash: sha256 over the stable facts. Clock, PID, uptime and probe timings are left out, so an unchanged host
// hashes identically on every discovery.
func Hash(o Observation) string {
	type stableCert struct {
		Role, Path, Subject, Issuer, NotAfter, SHA256, Mode, Owner, Group string
		Exists                                                            bool
		DNSNames, IPAddresses                                             []string
		Key                                                               KeyFile
	}
	type stable struct {
		Host      Host
		Package   Package
		Service   Service
		Listeners []Listener
		Files     []File
		Effective map[string][]string
		Valid     bool
		Certs     []stableCert
		System    System
		State     string
	}
	s := stable{Host: o.Host, Package: o.Package, Service: o.Service, Listeners: o.Listeners, Files: o.Config.Files,
		Effective: o.Config.Effective, Valid: o.Config.Validation.Valid, System: o.System, State: o.State}
	s.Service.MainPID, s.Service.ActiveEnterTimestamp = 0, ""
	s.Host.Arch = o.Host.Arch
	for _, c := range o.Certificates {
		s.Certs = append(s.Certs, stableCert{Role: c.Role, Path: c.Path, Subject: c.Subject, Issuer: c.Issuer, NotAfter: c.NotAfter, SHA256: c.SHA256,
			Mode: c.Mode, Owner: c.Owner, Group: c.Group, Exists: c.Exists, DNSNames: c.DNSNames, IPAddresses: c.IPAddresses, Key: c.Key})
	}
	b, _ := json.Marshal(s)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
