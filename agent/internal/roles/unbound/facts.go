package unbound

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"adguard-admin/agent/internal/execx"
)

// Env is everything the role reads from or does to the host. Tests replace Root and Run.
type Env struct {
	Root string
	Run  execx.Runner
	// IsLoadBalancer reports whether this host is a dedicated director (a keepalived or dnsdist role is desired).
	IsLoadBalancer func() bool
	// Arch is runtime.GOARCH unless a test sets it.
	Arch string
	// PID1Systemd is true when systemd is the init system (a test sets it; production reads /run/systemd/system).
	PID1Systemd *bool
	// Sleep, Now and Query are replaced in tests; nil means the real ones.
	Sleep func(time.Duration)
	Now   func() time.Time
	Query QueryFunc
}

func (e Env) path(p string) string { return filepath.Join(e.Root, p) }

func (e Env) read(p string) ([]byte, error) { return os.ReadFile(e.path(p)) }

func (e Env) exists(p string) bool {
	_, err := os.Lstat(e.path(p))
	return err == nil
}

func (e Env) arch() string {
	if e.Arch != "" {
		return e.Arch
	}
	return runtime.GOARCH
}

func (e Env) systemd() bool {
	if e.PID1Systemd != nil {
		return *e.PID1Systemd
	}
	fi, err := os.Stat(e.path("/run/systemd/system"))
	return err == nil && fi.IsDir()
}

// Platform is a (distribution, release, architecture) the managed installation may run on.
type Platform struct {
	ID, Version, Arch string
}

func (p Platform) String() string { return p.ID + " " + p.Version + " " + p.Arch }

// Facts is what preflight learns before anything is changed.
type Facts struct {
	Platform      Platform
	PrettyName    string
	Systemd       bool
	HasApt        bool
	MemTotalMiB   int
	CPUs          int
	VarFreeMiB    int
	IPv6Loopback  bool
	Existing      []string // everything that says an Unbound is already there
	Conflicts     []string // listeners already on the ports the installation needs
	Listeners     []string // every non-unbound listener now, for the bystander comparison
	ResolvConf    ResolvSnapshot
	PolicyRCd     bool // an existing policy-rc.d (never touched)
	ApparmorLocal bool // an operator override file for the unbound profile exists and is non-empty (never touched)
	Resolvconf    []string
	LoadBalancer  bool
	AptInsecure   bool
	DpkgBusy      string
	Audit         string
}

// ResolvSnapshot lets the verification prove /etc/resolv.conf and the resolver stack are exactly as they were.
type ResolvSnapshot struct {
	Link     string `json:"link"`
	SHA256   string `json:"sha256"`
	Resolved string `json:"systemd_resolved"`
}

func parseOSRelease(b []byte) (id, ver, pretty string) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			id = v
		case "VERSION_ID":
			ver = v
		case "PRETTY_NAME":
			pretty = v
		}
	}
	return
}

func meminfoMiB(b []byte) int {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if f := strings.Fields(sc.Text()); len(f) >= 2 && f[0] == "MemTotal:" {
			kb, _ := strconv.Atoi(f[1])
			return kb / 1024
		}
	}
	return 0
}

// SnapshotResolver records the resolver configuration the installation must leave alone.
func (e Env) SnapshotResolver(ctx context.Context) ResolvSnapshot {
	var s ResolvSnapshot
	if l, err := os.Readlink(e.path("/etc/resolv.conf")); err == nil {
		s.Link = l
	}
	if b, err := e.read("/etc/resolv.conf"); err == nil {
		sum := sha256.Sum256(b)
		s.SHA256 = hex.EncodeToString(sum[:])
	}
	if out, _, err := e.Run.Run(ctx, "systemctl", "is-active", "systemd-resolved"); err == nil || len(out) > 0 {
		s.Resolved = strings.TrimSpace(string(out))
	}
	return s
}

// Listener is one listening socket as ss reports it.
type Listener struct {
	Proto   string `json:"proto"`
	Addr    string `json:"addr"`
	Port    int    `json:"port"`
	Process string `json:"process"`
}

func (l Listener) String() string {
	return fmt.Sprintf("%s %s:%d %s", l.Proto, l.Addr, l.Port, l.Process)
}

// ParseSS reads `ss -H -lntup`.
func ParseSS(out []byte) []Listener {
	var res []Listener
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		proto := f[0]
		if proto != "tcp" && proto != "udp" {
			continue
		}
		host, port, err := net.SplitHostPort(f[4])
		if err != nil {
			continue
		}
		p, _ := strconv.Atoi(port)
		host = strings.Trim(host, "[]")
		if i := strings.Index(host, "%"); i >= 0 {
			host = host[:i]
		}
		proc := ""
		if i := strings.Index(line, `users:(("`); i >= 0 {
			rest := line[i+len(`users:(("`):]
			proc = rest[:strings.Index(rest, `"`)]
		}
		res = append(res, Listener{Proto: proto, Addr: host, Port: p, Process: proc})
	}
	return res
}

func (e Env) listeners(ctx context.Context) ([]Listener, error) {
	out, _, err := e.Run.Run(ctx, "ss", "-H", "-lntup")
	if err != nil {
		return nil, err
	}
	return ParseSS(out), nil
}

// wildcardOrLoopback is true for an address that a bind on loopback would collide with.
func collides(addr string) bool {
	switch addr {
	case "*", "0.0.0.0", "::", "127.0.0.1", "::1":
		return true
	}
	return strings.HasPrefix(addr, "127.")
}

// Gather collects the facts. It changes nothing: it reads files, asks ss, dpkg and systemctl, and checks the package-manager lock
// without taking it.
func (e Env) Gather(ctx context.Context, port int) (Facts, error) {
	var f Facts
	if b, err := e.read("/etc/os-release"); err == nil {
		id, ver, pretty := parseOSRelease(b)
		f.Platform = Platform{ID: id, Version: ver, Arch: e.arch()}
		f.PrettyName = pretty
	}
	f.Systemd = e.systemd()
	if _, err := e.Run.LookPath("apt-get"); err == nil {
		if _, err2 := e.Run.LookPath("dpkg"); err2 == nil {
			f.HasApt = true
		}
	}
	if b, err := e.read("/proc/meminfo"); err == nil {
		f.MemTotalMiB = meminfoMiB(b)
	}
	f.CPUs = runtime.NumCPU()
	var st syscall.Statfs_t
	if err := syscall.Statfs(e.path("/var"), &st); err == nil {
		f.VarFreeMiB = int(uint64(st.Bavail) * uint64(st.Bsize) >> 20)
	}
	if b, err := e.read("/proc/net/if_inet6"); err == nil && strings.Contains(string(b), "00000000000000000000000000000001") {
		dis, _ := e.read("/proc/sys/net/ipv6/conf/lo/disable_ipv6")
		f.IPv6Loopback = strings.TrimSpace(string(dis)) != "1"
	}
	f.PolicyRCd = e.exists("/usr/sbin/policy-rc.d")
	if b, err := e.read("/etc/apparmor.d/local/usr.sbin.unbound"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
				f.ApparmorLocal = true
			}
		}
	}
	f.ResolvConf = e.SnapshotResolver(ctx)
	f.LoadBalancer = e.IsLoadBalancer != nil && e.IsLoadBalancer()

	// Anything that says an Unbound is already present.
	for _, p := range []string{"/usr/sbin/unbound", "/etc/unbound/unbound.conf", "/var/lib/unbound", "/lib/systemd/system/unbound.service", "/usr/lib/systemd/system/unbound.service", "/etc/systemd/system/unbound.service", "/etc/systemd/system/unbound.service.d", "/usr/local/sbin/unbound"} {
		if e.exists(p) {
			f.Existing = append(f.Existing, p)
		}
	}
	if out, _, err := e.Run.Run(ctx, "dpkg-query", "-W", "-f", "${Package} ${db:Status-Abbrev}\n", "unbound", "unbound-anchor", "unbound-host", "libunbound*"); err == nil || len(out) > 0 {
		for _, l := range strings.Split(string(out), "\n") {
			if t := strings.Fields(l); len(t) >= 2 && !strings.HasPrefix(t[1], "un") && !strings.HasPrefix(t[1], "pn") {
				f.Existing = append(f.Existing, "package "+t[0]+" ("+t[1]+")")
			}
		}
	}
	if out, _, err := e.Run.Run(ctx, "dpkg-query", "-W", "-f", "${Package} ${db:Status-Abbrev}\n", "resolvconf", "openresolv"); err == nil || len(out) > 0 {
		for _, l := range strings.Split(string(out), "\n") {
			if t := strings.Fields(l); len(t) >= 2 && strings.HasPrefix(t[1], "i") {
				f.Resolvconf = append(f.Resolvconf, t[0])
			}
		}
	}

	ls, err := e.listeners(ctx)
	if err != nil {
		return f, fmt.Errorf("cannot list listening sockets: %w", err)
	}
	for _, l := range ls {
		if l.Process == "unbound" {
			f.Existing = append(f.Existing, "process unbound listening on "+l.Addr+":"+strconv.Itoa(l.Port))
		}
		if (l.Port == port || l.Port == 8953) && collides(l.Addr) {
			f.Conflicts = append(f.Conflicts, l.String())
		}
		if l.Process != "unbound" {
			f.Listeners = append(f.Listeners, l.Proto+" "+l.Addr+":"+strconv.Itoa(l.Port))
		}
	}
	f.AptInsecure = e.aptInsecure(ctx)
	f.DpkgBusy = e.dpkgBusy()
	if out, _, _ := e.Run.Run(ctx, "dpkg", "--audit"); strings.TrimSpace(string(out)) != "" {
		f.Audit = strings.TrimSpace(string(out))
	}
	return f, nil
}

// aptInsecure reports a configuration that would let apt install unauthenticated packages; the installation refuses it.
func (e Env) aptInsecure(ctx context.Context) bool {
	out, _, err := e.Run.Run(ctx, "apt-config", "dump")
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(out), "\n") {
		l = strings.ToLower(strings.TrimSpace(l))
		if (strings.HasPrefix(l, "apt::get::allowunauthenticated ") || strings.HasPrefix(l, "acquire::allowinsecurerepositories ") ||
			strings.HasPrefix(l, "acquire::allowdowngradetoinsecurerepositories ")) && strings.Contains(l, `"true"`) {
			return true
		}
	}
	return false
}

// dpkgBusy tests the package-manager locks without taking them. dpkg and apt use POSIX (fcntl) locks, which flock cannot see, so
// F_GETLK asks the kernel whether a write lock would be refused.
func (e Env) dpkgBusy() string {
	for _, p := range []string{"/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock", "/var/lib/apt/lists/lock"} {
		f, err := os.OpenFile(e.path(p), os.O_RDWR, 0)
		if err != nil {
			continue
		}
		lk := syscall.Flock_t{Type: syscall.F_WRLCK, Whence: 0, Start: 0, Len: 0}
		err = syscall.FcntlFlock(f.Fd(), syscall.F_GETLK, &lk)
		f.Close()
		if err == nil && lk.Type != syscall.F_UNLCK {
			return p
		}
	}
	return ""
}
