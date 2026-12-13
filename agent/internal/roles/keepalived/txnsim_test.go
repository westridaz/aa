package keepalived

// A deterministic stand-in for the service manager, keepalived and the kernel's
// IPVS table, used to drive the configuration transaction through every success
// and failure path.
//
// WHAT THIS IS NOT. Nothing here runs keepalived, systemd or IPVS. The model
// below applies a configuration by reading the file and rebuilding a table from
// it, and it is exactly as faithful as the assumptions written next to it:
//
//   - `keepalived --use-file=F --config-test` exits non-zero for a file the test
//     marks as rejected (a stand-in for a syntax error);
//   - `systemctl reload` rebuilds the table from the file, with every weight
//     reset to the configured one (the pessimistic assumption: drains are lost);
//   - after a reload the new table can appear only after N listings (keepalived
//     applies a reload asynchronously).
//
// Whether the real keepalived behaves like that is what the live TEST-LB
// acceptance procedure in docs/design/encrypted-dns-phase4a-safe-apply.md must
// establish. These tests prove the agent's logic, not keepalived's behaviour.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/roles"
	"adguard-admin/agent/internal/services"
)

type kSvc struct {
	sched string
	dests map[string]int // "addr:port" -> weight
	order []string
}

type fakeSystem struct {
	mu       sync.Mutex
	programs map[string]bool
	confPath string
	active   bool
	kernel   map[string]*kSvc
	pending  map[string]*kSvc // the table that appears after kernelDelay listings
	listings int
	Calls    []string

	// failure injection
	hangValidate  bool
	unsupported   bool
	reject        func(conf string) bool // a config the validator refuses
	reloadFails   int                    // -1: always
	restartFails  int
	startFails    int
	stopFails     int
	kernelIgnores bool
	kernelDelay   int
	onCall        func(name string, args []string) // may block or panic (crash injection)
}

func newFakeSystem(confPath string) *fakeSystem {
	return &fakeSystem{programs: map[string]bool{"systemctl": true, "keepalived": true, "ipvsadm": true, "apt-get": true, "modprobe": true, "sysctl": true},
		confPath: confPath, kernel: map[string]*kSvc{}}
}

func (f *fakeSystem) LookPath(name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.programs[name] {
		return "/usr/bin/" + name, nil
	}
	return "", errors.New("not found: " + name)
}

func (f *fakeSystem) RunInput(ctx context.Context, _ []byte, name string, args ...string) ([]byte, []byte, error) {
	return f.Run(ctx, name, args...)
}

func (f *fakeSystem) called(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.Calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func (f *fakeSystem) callsMatching(prefix string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.Calls {
		if strings.HasPrefix(c, prefix) {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeSystem) resetCalls() { f.mu.Lock(); f.Calls = nil; f.mu.Unlock() }

// buildKernel is what keepalived programs for a configuration text.
func buildKernel(conf string) map[string]*kSvc {
	k := map[string]*kSvc{}
	m, err := parseConf(conf)
	if err != nil {
		return k
	}
	for _, v := range m.VS {
		s := &kSvc{sched: v.Sched, dests: map[string]int{}}
		for _, rs := range v.Reals {
			a := net.JoinHostPort(rs.Addr, strconv.Itoa(rs.Port))
			s.dests[a] = rs.Weight
			s.order = append(s.order, a)
		}
		k[v.Proto+" "+net.JoinHostPort(v.VIP, strconv.Itoa(v.Port))] = s
	}
	return k
}

// applyConfigFile is a (re)load or (re)start: the table follows the file.
func (f *fakeSystem) applyConfigFile() {
	if f.kernelIgnores {
		return
	}
	raw, err := os.ReadFile(f.confPath)
	if err != nil {
		return
	}
	next := buildKernel(string(raw))
	if f.kernelDelay > 0 {
		f.pending, f.listings = next, 0
		return
	}
	f.kernel = next
}

func (f *fakeSystem) listing() string {
	if f.pending != nil {
		f.listings++
		if f.listings > f.kernelDelay {
			f.kernel, f.pending = f.pending, nil
		}
	}
	var b strings.Builder
	b.WriteString("IP Virtual Server version 1.2.1 (size=4096)\nProt LocalAddress:Port Scheduler Flags\n  -> RemoteAddress:Port           Forward Weight ActiveConn InActConn\n")
	keys := make([]string, 0, len(f.kernel))
	for k := range f.kernel {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		s := f.kernel[k]
		fmt.Fprintf(&b, "%s %s\n", strings.Replace(k, " ", "  ", 1), s.sched)
		for _, a := range s.order {
			fmt.Fprintf(&b, "  -> %-30s Route   %d      0          0\n", a, s.dests[a])
		}
	}
	return b.String()
}

func take(n *int) bool {
	if *n == 0 {
		return false
	}
	if *n > 0 {
		*n--
	}
	return true
}

func (f *fakeSystem) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	f.mu.Lock()
	f.Calls = append(f.Calls, strings.TrimSpace(name+" "+strings.Join(args, " ")))
	hook := f.onCall
	f.mu.Unlock()
	if hook != nil {
		hook(name, args)
	}
	exit1 := errors.New("exit status 1")
	if name == "env" && len(args) > 1 { // env DEBIAN_FRONTEND=... apt-get install ...
		name, args = args[1], args[2:]
	}
	switch name {
	case "keepalived":
		for _, a := range args {
			if a == "--config-test" {
				return f.configTest(ctx, args)
			}
		}
		return []byte("Keepalived v2.2.8 (04/04,2023)"), nil, nil
	case "systemctl":
		f.mu.Lock()
		defer f.mu.Unlock()
		switch args[0] {
		case "is-active":
			if f.active {
				return nil, nil, nil
			}
			return nil, nil, exit1
		case "reload":
			if take(&f.reloadFails) || !f.active {
				return nil, []byte("Job for keepalived.service failed"), errors.New("systemctl reload: exit status 1: Job failed")
			}
			f.applyConfigFile()
		case "restart":
			if take(&f.restartFails) {
				return nil, nil, errors.New("systemctl restart: exit status 1")
			}
			f.active = true
			f.applyConfigFile()
		case "enable":
			if take(&f.startFails) {
				return nil, nil, errors.New("systemctl enable: exit status 1")
			}
			f.active = true
			f.applyConfigFile()
		case "stop":
			if take(&f.stopFails) {
				return nil, nil, errors.New("systemctl stop: exit status 1")
			}
			f.active, f.kernel, f.pending = false, map[string]*kSvc{}, nil
		}
		return nil, nil, nil
	case "ipvsadm":
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(args) > 0 && args[0] == "-Ln" {
			return []byte(f.listing()), nil, nil
		}
		if len(args) > 0 && args[0] == "-e" { // -e -t|-u VIP:PORT -r ADDR:PORT -g -w N
			proto := map[string]string{"-t": "TCP", "-u": "UDP"}[args[1]]
			svc, ok := f.kernel[proto+" "+args[2]]
			if !ok {
				return nil, []byte("Memory allocation problem"), exit1
			}
			if _, ok := svc.dests[args[4]]; !ok {
				return nil, []byte("No such destination"), exit1
			}
			w, _ := strconv.Atoi(args[7])
			svc.dests[args[4]] = w
		}
		return nil, nil, nil
	case "apt-get":
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, a := range args {
			if a == "ipvsadm" || a == "keepalived" {
				f.programs[a] = true
			}
		}
	}
	return nil, nil, nil
}

func (f *fakeSystem) configTest(ctx context.Context, args []string) ([]byte, []byte, error) {
	if f.unsupported {
		return nil, []byte("keepalived: unrecognized option '--config-test'\nUsage: keepalived [OPTION...]"), errors.New("exit status 1")
	}
	if f.hangValidate {
		<-ctx.Done()
		return nil, nil, errors.New("signal: killed")
	}
	path := ""
	for _, a := range args {
		path = strings.TrimPrefix(a, "--use-file=")
		if path != a {
			break
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, []byte("cannot read " + path), errors.New("exit status 1")
	}
	if f.reject != nil && f.reject(string(raw)) {
		// A realistic validator echoes the offending line, which may be a secret.
		return nil, []byte("(Line 12) unknown keyword in " + path + "\n  auth_pass 8charsMx\n"), errors.New("exit status 6")
	}
	return nil, nil, nil
}

// ---- the environment ---------------------------------------------------------

type txnEnv struct {
	t     *testing.T
	dir   string
	sys   *fakeSystem
	role  *Role
	mu    sync.Mutex
	now   time.Time
	owner atomic.Bool
}

func (e *txnEnv) clock() time.Time { e.mu.Lock(); defer e.mu.Unlock(); return e.now }
func (e *txnEnv) advance(d time.Duration) {
	e.mu.Lock()
	e.now = e.now.Add(d)
	e.mu.Unlock()
}

func newTxnEnv(t *testing.T) *txnEnv {
	t.Helper()
	dir := t.TempDir()
	e := &txnEnv{t: t, dir: dir, now: time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)}
	e.sys = newFakeSystem(filepath.Join(dir, "etc", "keepalived.conf"))
	e.owner.Store(true)
	e.role = e.newRole()
	return e
}

// newRole builds a role over the same files and the same "host", like an agent
// process that has just started.
func (e *txnEnv) newRole() *Role {
	r := NewWithDirs(services.Host{R: e.sys}, config.Dirs{State: filepath.Join(e.dir, "state")})
	r.ConfPath = e.sys.confPath
	r.ModulesLoad = filepath.Join(e.dir, "ipvs.conf")
	r.DirectorSysctl = filepath.Join(e.dir, "director.conf")
	r.ProcRoot = filepath.Join(e.dir, "proc")
	r.DockerEnvPath = filepath.Join(e.dir, "no-dockerenv")
	_ = os.MkdirAll(filepath.Join(r.ProcRoot, "sys", "net", "ipv4", "vs"), 0o755)
	_ = os.MkdirAll(filepath.Join(r.ProcRoot, "net"), 0o755)
	_ = os.WriteFile(filepath.Join(r.ProcRoot, "net", "ip_vs"), []byte("IP Virtual Server version 1.2.1 (size=4096)\n"), 0o644)
	r.Interfaces = fakeInterfaces
	r.Addrs = func(i net.Interface) ([]net.Addr, error) { return fakeAddrs(e.owner.Load())(i) }
	r.Now = e.clock
	r.Sleep = e.advance
	r.Systemd = func() bool { return true }
	r.ValidateTimeout = 2 * time.Second
	r.VerifyTimeout = 5 * time.Second
	r.VerifyInterval = 500 * time.Millisecond
	r.BackoffBase = time.Minute
	r.BackoffMax = 8 * time.Minute
	return r
}

func (e *txnEnv) spec(replace ...string) *Spec {
	e.t.Helper()
	raw := goldenSpecs[3].spec // dual-stack, two backends
	for i := 0; i+1 < len(replace); i += 2 {
		if !strings.Contains(raw, replace[i]) {
			e.t.Fatalf("spec has no %q", replace[i])
		}
		raw = strings.Replace(raw, replace[i], replace[i+1], 1)
	}
	return decodeGolden(e.t, raw)
}

func (e *txnEnv) converge(s *Spec) error {
	_, err := e.role.Converge(context.Background(), s, "h", func(string, string) {})
	return err
}

func (e *txnEnv) must(s *Spec) {
	e.t.Helper()
	if err := e.converge(s); err != nil {
		e.t.Fatalf("converge: %v", err)
	}
}

func (e *txnEnv) active() string {
	raw, err := os.ReadFile(e.sys.confPath)
	if err != nil {
		return ""
	}
	return string(raw)
}

func (e *txnEnv) lkg() string {
	raw, _ := os.ReadFile(e.role.lkgPath())
	return string(raw)
}

func (e *txnEnv) journal() string {
	raw, err := os.ReadFile(e.role.journalPath())
	if err != nil {
		return ""
	}
	return string(raw)
}

func (e *txnEnv) weight(vsKey, dest string) int {
	e.sys.mu.Lock()
	defer e.sys.mu.Unlock()
	return e.sys.kernel[vsKey].dests[dest]
}

func (e *txnEnv) noCandidates() {
	e.t.Helper()
	if m, _ := filepath.Glob(filepath.Join(filepath.Dir(e.sys.confPath), ".candidate-*")); len(m) != 0 {
		e.t.Fatalf("temporary candidate files left behind: %v", m)
	}
}

func rolesCommon() roles.Common {
	return roles.Common{State: "ready", DesiredHash: "d", AppliedHash: "d", Version: "2.2.8"}
}

func (f *fakeSystem) snapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.Calls...)
}
