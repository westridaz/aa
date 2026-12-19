package unbound

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/roles"
)

var testPlatform = Platform{ID: "ubuntu", Version: "26.04", Arch: "amd64"}

func withMatrix(t *testing.T, rows ...Support) {
	old := Matrix
	Matrix = rows
	t.Cleanup(func() { Matrix = old })
}

func supported() Support {
	return Support{Platform: testPlatform, Managed: true, Tier: TierRealVM, Evidence: "test"}
}

const simOK = `NOTE: This is only a simulation!
Inst libunbound8 (1.24.2-1ubuntu2.4 Ubuntu:26.04/resolute-updates [amd64])
Inst unbound-anchor (1.24.2-1ubuntu2.4 Ubuntu:26.04/resolute-updates [amd64])
Inst dns-root-data (2025080400build1 Ubuntu:26.04/resolute [all])
Inst unbound (1.24.2-1ubuntu2.4 Ubuntu:26.04/resolute-updates [amd64])
Conf libunbound8 (1.24.2-1ubuntu2.4 Ubuntu:26.04/resolute-updates [amd64])
`

// fakeHost is a scripted Debian-like host: dpkg and systemd state live in the struct, files in a temp root.
type fakeHost struct {
	t              *testing.T
	root           string
	mu             sync.Mutex
	pkg            map[string]string // name -> status abbreviation ("ii", "iU", "")
	active         bool
	enabled        string
	listen         []string // ss lines for unbound
	others         string
	calls          []string
	failOn         string // substring of a command line that fails
	checkErr       bool
	sim            string
	resolvconfUnit string
}

func newHost(t *testing.T) (*fakeHost, Env) {
	root := t.TempDir()
	h := &fakeHost{t: t, root: root, pkg: map[string]string{}, others: `tcp LISTEN 0 4096 0.0.0.0:53 0.0.0.0:* users:(("AdGuardHome",pid=9,fd=7))` + "\n", sim: simOK}
	for _, d := range []string{"etc", "proc/net", "proc/sys/kernel/random", "proc/sys/net/ipv6/conf/lo", "run/systemd/system", "var/cache/apt/archives", "usr/share/dns", "var/lib", "var/lib/dpkg"} {
		os.MkdirAll(filepath.Join(root, d), 0o755)
	}
	w := func(p, c string) { os.WriteFile(filepath.Join(root, p), []byte(c), 0o644) }
	w("etc/os-release", "ID=ubuntu\nVERSION_ID=\"26.04\"\nPRETTY_NAME=\"Ubuntu 26.04.1 LTS\"\n")
	w("proc/meminfo", "MemTotal:        4096000 kB\n")
	w("proc/net/if_inet6", "00000000000000000000000000000001 01 80 10 80       lo\n")
	w("proc/sys/net/ipv6/conf/lo/disable_ipv6", "0\n")
	w("proc/sys/kernel/random/boot_id", "boot-1\n")
	w("etc/resolv.conf", "nameserver 127.0.0.53\n")
	w("usr/share/dns/root.key", ". 172800 IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D\n")
	w("usr/share/dns/root.hints", "A.ROOT-SERVERS.NET. 3600000 A 198.41.0.4\n")
	os.WriteFile(filepath.Join(root, "var/lib/dpkg/lock-frontend"), nil, 0o644)
	f := &execx.Fake{Handler: h.handle}
	tr := true
	return h, Env{Root: root, Run: f, Arch: "amd64", PID1Systemd: &tr, Sleep: func(time.Duration) {}, Now: time.Now,
		Query: h.query, IsLoadBalancer: func() bool { return false }}
}

func (h *fakeHost) env(e Env, f *execx.Fake) {}

func (h *fakeHost) query(_ context.Context, network, addr, name string, cd bool) (Reply, error) {
	if h.checkErr {
		return Reply{}, errors.New("timeout")
	}
	if strings.Contains(name, "dnssec-failed") {
		if cd {
			return Reply{Answers: 1}, nil
		}
		return Reply{RCode: 2}, nil
	}
	return Reply{Answers: 1, AD: true}, nil
}

func (h *fakeHost) ss() string {
	return h.others + strings.Join(h.listen, "\n") + "\n"
}

func (h *fakeHost) handle(name string, args []string) execx.Result {
	h.mu.Lock()
	defer h.mu.Unlock()
	line := strings.TrimSpace(name + " " + strings.Join(args, " "))
	h.calls = append(h.calls, line)
	if h.failOn != "" && strings.Contains(line, h.failOn) {
		return execx.Result{Err: errors.New("boom"), Stderr: "boom"}
	}
	w := func(p, c string) {
		os.MkdirAll(filepath.Dir(filepath.Join(h.root, p)), 0o755)
		os.WriteFile(filepath.Join(h.root, p), []byte(c), 0o644)
	}
	switch {
	case name == "ss":
		return execx.Result{Stdout: h.ss()}
	case name == "dpkg-query":
		var out strings.Builder
		for _, a := range args {
			if strings.HasPrefix(a, "$") || a == "-W" || a == "-f" {
				continue
			}
			if st, ok := h.pkg[a]; ok && st != "" {
				out.WriteString(a + " " + st + " 1.24.2\n")
				if len(args) == 4 && args[0] == "-W" { // single package, no name in format
					return execx.Result{Stdout: st + " 1.24.2"}
				}
			}
		}
		if len(args) == 4 && args[0] == "-W" { // single query that found nothing
			return execx.Result{Err: errors.New("no packages found")}
		}
		return execx.Result{Stdout: out.String()}
	case name == "dpkg" && len(args) > 0 && args[0] == "--audit":
		return execx.Result{}
	case name == "apt-config":
		return execx.Result{Stdout: `APT::Get::Assume-Yes "false";` + "\n"}
	case name == "apt-get" && contains(args, "-s"):
		return execx.Result{Stdout: h.sim}
	case name == "apt-get" && contains(args, "--download-only"):
		for _, p := range []string{"libunbound8", "unbound-anchor", "dns-root-data", "unbound"} {
			v := "1.24.2-1ubuntu2.4"
			if p == "dns-root-data" {
				v = "2025080400build1"
			}
			w("var/cache/apt/archives/"+p+"_"+v+"_amd64.deb", "x")
		}
		return execx.Result{}
	case name == "dpkg" && args[0] == "--unpack":
		for _, a := range args[1:] {
			base := filepath.Base(a)
			h.pkg[strings.SplitN(base, "_", 2)[0]] = "iU"
		}
		w("etc/unbound/unbound.conf", "include-toplevel: \"/etc/unbound/unbound.conf.d/*.conf\"\n")
		return execx.Result{}
	case name == "dpkg" && args[0] == "--configure":
		for _, a := range args[1:] {
			h.pkg[a] = "ii"
			if a == "unbound" {
				w("var/lib/unbound/root.key", ". 86400 IN DNSKEY 257 3 8 AwEAAaz\n")
				h.active, h.enabled = true, "enabled"
				h.listen = []string{
					`tcp LISTEN 0 256 127.0.0.1:5335 0.0.0.0:* users:(("unbound",pid=77,fd=4))`,
					`udp UNCONN 0 0 127.0.0.1:5335 0.0.0.0:* users:(("unbound",pid=77,fd=3))`,
					`tcp LISTEN 0 256 [::1]:5335 [::]:* users:(("unbound",pid=77,fd=6))`,
					`udp UNCONN 0 0 [::1]:5335 [::]:* users:(("unbound",pid=77,fd=5))`,
					`tcp LISTEN 0 256 127.0.0.1:8953 0.0.0.0:* users:(("unbound",pid=77,fd=8))`,
				}
			}
		}
		return execx.Result{}
	case name == "dpkg" && args[0] == "--purge":
		for _, a := range args[1:] {
			delete(h.pkg, a)
			if a == "unbound" {
				h.active, h.listen = false, nil
				os.Remove(filepath.Join(h.root, "etc/unbound/unbound.conf"))
			}
		}
		return execx.Result{}
	case name == "unbound-checkconf":
		if h.checkErr2() {
			return execx.Result{Err: errors.New("exit 1"), Stderr: "error in config"}
		}
		return execx.Result{}
	case name == "systemctl" && args[0] == "show":
		if h.active {
			return execx.Result{Stdout: "ActiveState=active\nSubState=running\nMainPID=77\nUnitFileState=" + h.enabled + "\n"}
		}
		return execx.Result{Stdout: "ActiveState=inactive\nSubState=dead\nMainPID=0\nUnitFileState=" + h.enabled + "\n"}
	case name == "systemctl" && args[0] == "is-active" && len(args) > 1 && args[1] == "unbound":
		if h.active {
			return execx.Result{Stdout: "active\n"}
		}
		return execx.Result{Stdout: "inactive\n", Err: errors.New("exit 3")}
	case name == "systemctl" && args[0] == "is-active":
		return execx.Result{Stdout: "active\n"}
	case name == "systemctl" && args[0] == "is-enabled":
		if h.resolvconfUnit != "" && strings.Contains(line, "resolvconf") {
			return execx.Result{Stdout: h.resolvconfUnit + "\n"}
		}
		return execx.Result{Stdout: "disabled\n", Err: errors.New("exit 1")}
	case name == "systemctl" && (args[0] == "stop"):
		h.active, h.listen = false, nil
		return execx.Result{}
	case name == "systemctl" && args[0] == "disable":
		if strings.Contains(line, "resolvconf") {
			h.resolvconfUnit = "disabled"
		} else {
			h.enabled = "disabled"
		}
		return execx.Result{}
	}
	return execx.Result{}
}

func (h *fakeHost) checkErr2() bool { return h.failOn == "checkconf-fail" }

func contains(a []string, s string) bool {
	for _, x := range a {
		if x == s {
			return true
		}
	}
	return false
}

func (h *fakeHost) sawCall(sub string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, c := range h.calls {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
}

func (h *fakeHost) idx(sub string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i, c := range h.calls {
		if strings.Contains(c, sub) {
			return i
		}
	}
	return -1
}

func specJSON(t *testing.T, mod func(*Spec)) []byte {
	s := Spec{Enabled: true, Requires: []string{Capability}, Settings: Settings{Threads: 2, MsgCacheMiB: 128, RRsetMiB: 256, IPv6: "auto", Port: 5335}, Verify: DefaultVerify}
	if mod != nil {
		mod(&s)
	}
	s.Approval = &Approval{PlanHash: PlanHash(s.Settings, s.Verify), ApprovedBy: "admin", ApprovedAt: "2026-12-16T18:00:00Z"}
	b, _ := json.Marshal(s)
	return b
}

func newRole(t *testing.T) (*fakeHost, *Role, *Spec) {
	h, env := newHost(t)
	r := New(env, filepath.Join(t.TempDir(), "unbound"))
	spec, err := r.Decode(specJSON(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	return h, r, spec.(*Spec)
}

func noop(string, string) {}

func TestDefaultOffAndRequiresCapability(t *testing.T) {
	_, r, _ := newRole(t)
	if s, err := r.Decode([]byte(`{"enabled":false}`)); err != nil || s.(*Spec).Enabled {
		t.Fatalf("a disabled spec must be accepted and stay off: %v", err)
	}
	if _, err := r.Decode([]byte(`{"enabled":true,"settings":{}}`)); err == nil || !strings.Contains(err.Error(), "require") {
		t.Fatalf("an enabled spec without the required capability must be refused: %v", err)
	}
	if _, err := r.Decode([]byte(`{"enabled":true,"requires":["resolver.unbound.install.v1"],"unknown":1}`)); err == nil {
		t.Fatal("unknown fields must be refused")
	}
}

func TestInstallNeedsApprovalOfTheExactPlan(t *testing.T) {
	_, r, _ := newRole(t)
	good := specJSON(t, nil)
	var s Spec
	_ = json.Unmarshal(good, &s)
	s.Settings.Threads = 4 // changed after approval
	b, _ := json.Marshal(s)
	if _, err := r.Decode(b); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("a spec changed after approval must be refused: %v", err)
	}
	s.Approval = nil
	b, _ = json.Marshal(s)
	if _, err := r.Decode(b); err == nil || !strings.Contains(err.Error(), "approval") {
		t.Fatalf("a spec without approval must be refused: %v", err)
	}
}

func TestPlanHashVector(t *testing.T) {
	// The manager (Python) computes the same value; backend/tests/test_c2_unbound.py holds the same vector.
	got := PlanHash(Settings{Threads: 2, MsgCacheMiB: 128, RRsetMiB: 256, IPv6: "auto", Port: 5335}, DefaultVerify)
	if got != "dbef1691e51b7c9d252e78784a2da60626c35dfcb7bf201de71034194f12ca58" {
		t.Fatalf("the canonical plan hash changed (the manager computes the same value): %s", got)
	}
}

func TestMemoryAwareDefaultsAndUnsafeCaches(t *testing.T) {
	cases := map[int][2]int{512: {16, 32}, 1024: {32, 64}, 2048: {64, 128}, 4096: {128, 256}, 16384: {128, 256}}
	for mem, want := range cases {
		m, rr := DefaultCaches(mem)
		if m != want[0] || rr != want[1] {
			t.Errorf("%d MiB: got %d/%d want %v", mem, m, rr, want)
		}
	}
	if err := ValidateSettings(Settings{Threads: 2, MsgCacheMiB: 128, RRsetMiB: 256, IPv6: "auto", Port: 5335}, 512, 2); err == nil {
		t.Fatal("128/256 MiB caches on a 512 MiB host must be refused as unsafe")
	}
	if err := ValidateSettings(Settings{Threads: 2, MsgCacheMiB: 128, RRsetMiB: 256, IPv6: "auto", Port: 5335}, 4096, 2); err != nil {
		t.Fatalf("the TEST-DNS reference profile must fit a 4 GiB host: %v", err)
	}
	for _, port := range []int{53, 853, 8953, 80, 1023, 70000} {
		if err := ValidateSettings(Settings{Threads: 2, MsgCacheMiB: 16, RRsetMiB: 32, IPv6: "auto", Port: port}, 0, 2); err == nil {
			t.Errorf("port %d must be refused", port)
		}
	}
}

func TestGeneratedFragment(t *testing.T) {
	p := Params{Settings: Settings{Threads: 3, MsgCacheMiB: 64, RRsetMiB: 128, IPv6: "auto", Port: 5335}, IPv6: true, Hints: true, PlanHash: "abc"}
	a, b := Generate(p), Generate(p)
	if a != b {
		t.Fatal("generation must be deterministic")
	}
	for _, must := range []string{"interface: 127.0.0.1", "interface: ::1", "port: 5335", "num-threads: 3", "msg-cache-size: 64m", "rrset-cache-size: 128m",
		"msg-cache-slabs: 4", "prefetch: yes", "prefetch-key: yes", "qname-minimisation: yes", "log-queries: no", "access-control: 0.0.0.0/0 refuse", "do-tcp: yes", "do-udp: yes"} {
		if !strings.Contains(a, must) {
			t.Errorf("missing %q", must)
		}
	}
	for _, never := range []string{"interface: 0.0.0.0", "interface: ::\n", "port: 53\n", "tls-", "forward-zone", "log-queries: yes", "domain-insecure", "PRIVATE"} {
		if strings.Contains(a, never) {
			t.Errorf("must never contain %q", never)
		}
	}
	if strings.Contains(Generate(Params{Settings: p.Settings, IPv6: false, PlanHash: "x"}), "interface: ::1") {
		t.Fatal("no IPv6 listener when IPv6 is off")
	}
	if !strings.HasPrefix(a, Marker) {
		t.Fatal("the fragment must start with the ownership marker")
	}
}

func TestClosureRefusesUpgradesAndRemovals(t *testing.T) {
	if cl, err := Closure(simOK); err != nil || len(cl) != 4 {
		t.Fatalf("clean closure: %v %v", cl, err)
	}
	if _, err := Closure(simOK + "Inst libc6 [2.39-0ubuntu8.3] (2.39-0ubuntu8.4 Ubuntu:26.04/resolute-updates [amd64])\n"); err == nil || !strings.Contains(err.Error(), "upgrade libc6") {
		t.Fatalf("an upgrade of an unrelated package must be refused: %v", err)
	}
	if _, err := Closure(simOK + "Remv foo [1.0]\n"); err == nil {
		t.Fatal("a removal must be refused")
	}
}

func converge(t *testing.T, r *Role, s *Spec) (roles.Outcome, error) {
	return r.Converge(context.Background(), s, "h", noop)
}

func TestFreshInstallSucceedsAndIsReadyOnlyWhenEverythingIsProven(t *testing.T) {
	withMatrix(t, supported())
	h, r, s := newRole(t)
	out, err := converge(t, r, s)
	if err != nil || !out.Enabled {
		t.Fatalf("install: %v %+v", err, out)
	}
	rec, _ := LoadRecord(r.StateDir)
	if rec == nil || rec.Phase != PhaseReady || rec.FragmentSHA == "" || !rec.IPv6 {
		t.Fatalf("record: %+v", rec)
	}
	// order: update, simulate, download, unpack, configure deps, check, configure unbound; and no upgrade, no policy-rc.d, no restart
	order := []string{"-q update", "apt-get -s", "--download-only", "dpkg --unpack", "dpkg --configure libunbound8", "unbound-checkconf /", "dpkg --configure unbound"}
	prev := -1
	for _, o := range order {
		i := h.idx(o)
		if i < 0 || i <= prev {
			t.Fatalf("step %q out of order or missing (index %d after %d): %v", o, i, prev, h.calls)
		}
		prev = i
	}
	for _, bad := range []string{"upgrade", "dist-upgrade", "policy-rc.d", "restart", "reload", "apparmor", "resolv.conf"} {
		if h.sawCall(bad) {
			t.Errorf("the installation must never run %q", bad)
		}
	}
	if st, _ := r.Status(context.Background(), s, roles.Common{State: "ready"}); st == nil {
		t.Fatal("status")
	}
	var rep Report
	b, _ := json.Marshal(r.last)
	_ = json.Unmarshal(b, &rep)
	if !rep.Ready {
		t.Fatalf("report not ready: %s", b)
	}
	for _, id := range []string{"package_installed", "config_valid", "process_running", "sockets_expected", "no_port53", "no_external_listener", "trust_anchor", "resolution", "dnssec_valid", "dnssec_bogus", "enabled_at_boot", "resolver_preserved"} {
		if c, ok := rep.Get(id); !ok || c.Status != Passed {
			t.Errorf("check %s: %+v", id, c)
		}
	}
}

func TestRepeatedConvergenceDoesNothing(t *testing.T) {
	withMatrix(t, supported())
	h, r, s := newRole(t)
	if _, err := converge(t, r, s); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.calls = nil
	h.mu.Unlock()
	for i := 0; i < 3; i++ {
		if _, err := converge(t, r, s); err != nil {
			t.Fatalf("steady state %d: %v", i, err)
		}
	}
	for _, c := range h.calls {
		for _, bad := range []string{"apt-get", "dpkg --", "systemctl restart", "systemctl start", "systemctl stop", "systemctl reload", "systemctl enable", "systemctl disable"} {
			if strings.Contains(c, bad) {
				t.Errorf("a ready installation must not run %q again: %s", bad, c)
			}
		}
	}
}

func TestExistingUnboundIsRefusedAndNothingIsChanged(t *testing.T) {
	withMatrix(t, supported())
	for name, setup := range map[string]func(h *fakeHost){
		"package": func(h *fakeHost) { h.pkg["unbound"] = "ii" },
		"binary": func(h *fakeHost) {
			os.MkdirAll(filepath.Join(h.root, "usr/sbin"), 0o755)
			os.WriteFile(filepath.Join(h.root, "usr/sbin/unbound"), nil, 0o755)
		},
		"config": func(h *fakeHost) {
			os.MkdirAll(filepath.Join(h.root, "etc/unbound"), 0o755)
			os.WriteFile(filepath.Join(h.root, "etc/unbound/unbound.conf"), []byte("server:\n"), 0o644)
		},
		"process": func(h *fakeHost) {
			h.listen = []string{`tcp LISTEN 0 4096 127.0.0.1:5335 0.0.0.0:* users:(("unbound",pid=4,fd=4))`}
		},
		"unit": func(h *fakeHost) {
			os.MkdirAll(filepath.Join(h.root, "usr/lib/systemd/system"), 0o755)
			os.WriteFile(filepath.Join(h.root, "usr/lib/systemd/system/unbound.service"), nil, 0o644)
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, r, s := newRole(t)
			setup(h)
			_, err := converge(t, r, s)
			d, ok := roles.AsDeterministic(err)
			if err == nil || !ok || d.Class != roles.ClassPolicy || !strings.Contains(err.Error(), "existing_unbound") {
				t.Fatalf("must be a policy refusal naming existing_unbound: %v", err)
			}
			for _, c := range h.calls {
				for _, bad := range []string{"apt-get -", "dpkg --unpack", "dpkg --configure", "dpkg --purge", "systemctl stop", "systemctl disable"} {
					if strings.Contains(c, bad) && !strings.Contains(c, "-s ") {
						t.Fatalf("a refusal must change nothing, ran %q", c)
					}
				}
			}
			if rec, _ := LoadRecord(r.StateDir); rec != nil {
				t.Fatalf("a refusal leaves no record: %+v", rec)
			}
			if _, e := os.Stat(filepath.Join(h.root, Fragment)); e == nil {
				t.Fatal("the fragment must not exist after a refusal")
			}
		})
	}
}

func TestOtherRefusals(t *testing.T) {
	withMatrix(t, supported())
	cases := map[string]struct {
		setup func(h *fakeHost, e *Env)
		code  string
	}{
		"port 5335 in use": {func(h *fakeHost, e *Env) {
			h.others += `udp UNCONN 0 0 0.0.0.0:5335 0.0.0.0:* users:(("other",pid=3,fd=3))` + "\n"
		}, "port_conflict"},
		"control port in use": {func(h *fakeHost, e *Env) {
			h.others += `tcp LISTEN 0 1 127.0.0.1:8953 0.0.0.0:* users:(("x",pid=3,fd=3))` + "\n"
		}, "port_conflict"},
		"load balancer":        {func(h *fakeHost, e *Env) { e.IsLoadBalancer = func() bool { return true } }, "load_balancer"},
		"resolvconf installed": {func(h *fakeHost, e *Env) { h.pkg["resolvconf"] = "ii" }, "resolvconf_present"},
		"no systemd":           {func(h *fakeHost, e *Env) { f := false; e.PID1Systemd = &f }, "no_systemd"},
		"arm":                  {func(h *fakeHost, e *Env) { e.Arch = "arm64" }, "unsupported_platform"},
		"unauthenticated apt": {func(h *fakeHost, e *Env) {
			h.failOn = ""
			e.Run.(*execx.Fake).Handler = func(n string, a []string) execx.Result {
				if n == "apt-config" {
					return execx.Result{Stdout: "APT::Get::AllowUnauthenticated \"true\";\n"}
				}
				return h.handle(n, a)
			}
		}, "unauthenticated_apt"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h, env := newHost(t)
			c.setup(h, &env)
			r := New(env, filepath.Join(t.TempDir(), "u"))
			sp, _ := r.Decode(specJSON(t, nil))
			_, err := r.Converge(context.Background(), sp, "h", noop)
			if err == nil || !strings.Contains(err.Error(), c.code) {
				t.Fatalf("want %s: %v", c.code, err)
			}
			if h.sawCall("dpkg --unpack") || h.sawCall("--download-only") {
				t.Fatal("nothing may be downloaded or unpacked on a refusal")
			}
		})
	}
}

func TestUnsupportedPlatformIsRefusedWhateverTheManagerSends(t *testing.T) {
	withMatrix(t) // nothing qualified
	h, r, s := newRole(t)
	_, err := converge(t, r, s)
	if err == nil || !strings.Contains(err.Error(), "unsupported_platform") {
		t.Fatalf("%v", err)
	}
	if h.sawCall("apt-get") && !h.sawCall("apt-config") {
		t.Fatal("no package action on an unsupported platform")
	}
}

func TestPackageManagerLockIsTransient(t *testing.T) {
	withMatrix(t, supported())
	h, r, s := newRole(t)
	lock := filepath.Join(h.root, "var/lib/dpkg/lock-frontend")
	holdLock(t, lock)
	_, err := converge(t, r, s)
	if err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("a held lock must be a retryable busy error: %v", err)
	}
	if _, det := roles.AsDeterministic(err); det {
		t.Fatal("a busy package manager is transient, not deterministic")
	}
	if h.sawCall("--unpack") {
		t.Fatal("nothing runs while the package manager is busy")
	}
}

func TestFailureAfterUnpackRollsBackOnlyWhatItInstalled(t *testing.T) {
	withMatrix(t, supported())
	h, r, s := newRole(t)
	h.pkg["dns-root-data"] = "ii" // already there: must never be purged
	h.sim = strings.Replace(simOK, "Inst dns-root-data (2025080400build1 Ubuntu:26.04/resolute [all])\n", "", 1)
	h.failOn = "checkconf-fail"
	_, err := converge(t, r, s)
	d, ok := roles.AsDeterministic(err)
	if err == nil || !ok || d.Class != roles.ClassRejected || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("expected a rolled-back rejection: %v", err)
	}
	if h.pkg["dns-root-data"] != "ii" {
		t.Fatal("a package that was already installed must be left alone")
	}
	for _, p := range []string{"unbound", "unbound-anchor", "libunbound8"} {
		if _, there := h.pkg[p]; there {
			t.Errorf("%s must be purged by the rollback", p)
		}
	}
	if h.sawCall("--purge dns-root-data") || strings.Contains(strings.Join(h.calls, "\n"), "dns-root-data unbound") {
		t.Fatal("the purge list must not include pre-existing packages")
	}
	if _, e := os.Stat(filepath.Join(h.root, Fragment)); e == nil {
		t.Fatal("the agent's fragment must be removed by the rollback")
	}
	rec, _ := LoadRecord(r.StateDir)
	if rec == nil || rec.Phase != PhaseRolledBack {
		t.Fatalf("record: %+v", rec)
	}
}

func TestUnsafeListenerStopsAndRollsBack(t *testing.T) {
	withMatrix(t, supported())
	h, r, s := newRole(t)
	old := h.handle
	h.checkErr = false
	env := r.Env
	env.Run = &execx.Fake{Handler: func(n string, a []string) execx.Result {
		res := old(n, a)
		if n == "dpkg" && len(a) == 2 && a[0] == "--configure" && a[1] == "unbound" {
			h.mu.Lock()
			h.listen = append(h.listen, `udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:(("unbound",pid=77,fd=9))`)
			h.mu.Unlock()
		}
		return res
	}}
	r.Env = env
	_, err := converge(t, r, s)
	if err == nil || !strings.Contains(err.Error(), "unsafe listener") || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("a port-53 listener must stop and roll back: %v", err)
	}
	if !h.sawCall("systemctl stop unbound") {
		t.Fatal("the service must be stopped")
	}
}

func TestInstalledButNotVerifiedIsNotReadyAndKeepsThePackages(t *testing.T) {
	withMatrix(t, supported())
	h, r, s := newRole(t)
	h.checkErr = true // no outbound DNS
	_, err := converge(t, r, s)
	if err == nil || !strings.Contains(err.Error(), "not verified") {
		t.Fatalf("%v", err)
	}
	if _, det := roles.AsDeterministic(err); det {
		t.Fatal("a verification failure must be retried, not held as deterministic")
	}
	if h.sawCall("--purge") {
		t.Fatal("an outage outside the host must not remove a working installation")
	}
	rec, _ := LoadRecord(r.StateDir)
	if rec == nil || rec.Phase == PhaseReady {
		t.Fatalf("must not be recorded as ready: %+v", rec)
	}
	h.checkErr = false
	h.mu.Lock()
	h.calls = nil
	h.mu.Unlock()
	if _, err := converge(t, r, s); err != nil {
		t.Fatalf("verification must succeed once resolution works: %v", err)
	}
	if h.sawCall("apt-get") || h.sawCall("--unpack") {
		t.Fatal("retrying verification must not reinstall anything")
	}
	if rec, _ := LoadRecord(r.StateDir); rec.Phase != PhaseReady {
		t.Fatal("ready after a successful verification")
	}
}

func TestInterruptedInstallResumes(t *testing.T) {
	withMatrix(t, supported())
	h, r, s := newRole(t)
	h.failOn = "dpkg --configure libunbound8" // the agent is killed here, modelled as a transient failure of one step
	_, err := converge(t, r, s)
	if err == nil {
		t.Fatal("expected a failure")
	}
	rec, _ := LoadRecord(r.StateDir)
	if rec == nil {
		t.Fatal("record")
	}
	// the rollback ran for this failure; model a hard interruption instead by restoring a mid-install record
	rec.Phase, rec.Failure = PhaseUnpacked, ""
	for _, c := range rec.Closure {
		h.pkg[c.Name] = "iU"
	}
	_ = rec.Save(r.StateDir)
	h.failOn = ""
	h.mu.Lock()
	h.calls = nil
	h.mu.Unlock()
	if _, err := converge(t, r, s); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if h.sawCall("--download-only") || h.sawCall("--unpack") || h.sawCall("update") {
		t.Fatal("a resumed installation must not repeat the download or the unpack")
	}
	if rec, _ := LoadRecord(r.StateDir); rec.Phase != PhaseReady {
		t.Fatalf("phase %s", rec.Phase)
	}
}

func TestResolverConfigurationChangeIsReported(t *testing.T) {
	withMatrix(t, supported())
	h, r, s := newRole(t)
	if _, err := converge(t, r, s); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(h.root, "etc/resolv.conf"), []byte("nameserver 127.0.0.1\n"), 0o644)
	_, err := converge(t, r, s)
	if err == nil || !strings.Contains(err.Error(), "resolver_preserved") {
		t.Fatalf("a changed /etc/resolv.conf must be reported: %v", err)
	}
	if h.sawCall("resolv") && h.sawCall("restore") {
		t.Fatal("the agent must not rewrite resolv.conf")
	}
}

func TestResolvconfUnitIsDisabledAndReported(t *testing.T) {
	withMatrix(t, supported())
	h, r, s := newRole(t)
	h.resolvconfUnit = "enabled"
	if _, err := converge(t, r, s); err != nil {
		t.Fatal(err)
	}
	if h.resolvconfUnit != "disabled" {
		t.Fatal("the package's resolvconf integration must be disabled so it cannot redirect the resolver")
	}
	if rec, _ := LoadRecord(r.StateDir); !rec.ResolvconfUnitDisabled {
		t.Fatal("and recorded")
	}
}

func TestRebootIsRecordedAsProof(t *testing.T) {
	withMatrix(t, supported())
	h, r, s := newRole(t)
	if _, err := converge(t, r, s); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(h.root, "proc/sys/kernel/random/boot_id"), []byte("boot-2\n"), 0o644)
	if _, err := converge(t, r, s); err != nil {
		t.Fatal(err)
	}
	rec, _ := LoadRecord(r.StateDir)
	if len(rec.RebootVerified) != 1 || rec.RebootVerified[0].BootID != "boot-2" {
		t.Fatalf("a changed boot id with a healthy installation is the reboot proof: %+v", rec.RebootVerified)
	}
	if _, err := converge(t, r, s); err != nil || len(mustRec(r).RebootVerified) != 1 {
		t.Fatal("recorded once per boot")
	}
}

func mustRec(r *Role) *Record { rec, _ := LoadRecord(r.StateDir); return rec }

func TestDriftAndDeadServiceAreReportedNotRepaired(t *testing.T) {
	withMatrix(t, supported())
	h, r, s := newRole(t)
	if _, err := converge(t, r, s); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(h.root, Fragment), []byte(Marker+"\nserver:\n  port: 53\n"), 0o644)
	_, err := converge(t, r, s)
	if err == nil || !strings.Contains(err.Error(), "configuration_ownership") {
		t.Fatalf("drift must be reported: %v", err)
	}
	h.active = false
	h.mu.Lock()
	h.calls = nil
	h.mu.Unlock()
	_, err = converge(t, r, s)
	if err == nil || !strings.Contains(err.Error(), "process_running") {
		t.Fatalf("a stopped service must be reported: %v", err)
	}
	for _, c := range h.calls {
		if strings.Contains(c, "start") || strings.Contains(c, "restart") {
			t.Fatalf("this release never restarts or repairs a managed Unbound by itself: %s", c)
		}
	}
}

func TestSettingsChangeAfterInstallIsRefusedAndLeavesTheInstallation(t *testing.T) {
	withMatrix(t, supported())
	h, r, s := newRole(t)
	if _, err := converge(t, r, s); err != nil {
		t.Fatal(err)
	}
	s2, err := r.Decode(specJSON(t, func(x *Spec) { x.Settings.Threads = 4 }))
	if err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.calls = nil
	h.mu.Unlock()
	_, err = converge(t, r, s2.(*Spec))
	d, ok := roles.AsDeterministic(err)
	if err == nil || !ok || d.Class != roles.ClassPolicy {
		t.Fatalf("%v", err)
	}
	if len(h.calls) > 0 {
		t.Fatalf("no command may run: %v", h.calls)
	}
	if _, err := converge(t, r, &Spec{Enabled: false}); err == nil {
		t.Fatal("disabling an installed Unbound is not part of this release")
	}
}

func TestDisabledSpecDoesNothingOnAFreshHost(t *testing.T) {
	_, r, _ := newRole(t)
	h := r.Env.Run.(*execx.Fake)
	out, err := converge(t, r, &Spec{Enabled: false})
	if err != nil || out.Enabled || len(h.Calls) != 0 {
		t.Fatalf("default-off must be a no-op: %v %+v %v", err, out, h.Calls)
	}
}

func TestStatusNeverContainsSecrets(t *testing.T) {
	withMatrix(t, supported())
	h, r, s := newRole(t)
	if _, err := converge(t, r, s); err != nil {
		t.Fatal(err)
	}
	st, _ := r.Status(context.Background(), s, roles.Common{State: "ready"})
	b, _ := json.Marshal(st)
	for _, bad := range []string{"PRIVATE KEY", "password", "token", h.root} {
		if strings.Contains(string(b), bad) {
			t.Errorf("status contains %q", bad)
		}
	}
	_ = fmt.Sprint()
}

// The matrix only ever says "managed" for a platform shown to work in a real virtual machine, and only for amd64: nothing that was
// tested in a container, or not at all (arm64, armhf, other releases), may be installed on.
func TestMatrixOnlyHoldsRealMachineEvidence(t *testing.T) {
	orig := Matrix
	if len(orig) == 0 {
		t.Skip()
	}
	for _, s := range orig {
		if !s.Managed || s.Tier != TierRealVM || s.Platform.Arch != "amd64" || s.Evidence == "" {
			t.Errorf("row %+v is not real-machine amd64 evidence", s)
		}
	}
	for _, p := range []Platform{{ID: "ubuntu", Version: "26.04", Arch: "arm64"}, {ID: "ubuntu", Version: "26.04", Arch: "arm"}, {ID: "debian", Version: "11", Arch: "amd64"},
		{ID: "ubuntu", Version: "25.10", Arch: "amd64"}, {ID: "fedora", Version: "41", Arch: "amd64"}} {
		if _, ok := SupportFor(p); ok {
			t.Errorf("%v must not be supported", p)
		}
	}
	for _, p := range []Platform{{ID: "ubuntu", Version: "26.04", Arch: "amd64"}, {ID: "debian", Version: "13", Arch: "amd64"}} {
		if _, ok := SupportFor(p); !ok {
			t.Errorf("%v is qualified and must be listed", p)
		}
	}
}

func TestContainerEvidenceCannotMakeAPlatformManaged(t *testing.T) {
	orig := Matrix
	defer func() { Matrix = orig }()
	p := Platform{ID: "ubuntu", Version: "26.04", Arch: "amd64"}
	Matrix = []Support{{Platform: p, Managed: true, Tier: TierContainer, Evidence: "container"}}
	for _, r := range Refusals(Facts{Platform: p, Systemd: true, HasApt: true}, Settings{IPv6: "auto"}) {
		if r.Code == "unsupported_platform" {
			return
		}
	}
	t.Fatal("a container-tier row must still be refused")
}

// ---- R6.3 C5-R1: the fresh proof ------------------------------------------------------------------------------------- //

func TestProbeRunsTheVerificationNowWithTheNetworkChecksAndChangesNothing(t *testing.T) {
	withMatrix(t, supported())
	h, r, s := newRole(t)
	if _, err := converge(t, r, s); err != nil {
		t.Fatal(err)
	}
	before := len(h.calls)
	pr, err := r.Probe(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	if !pr.Report.Ready || !pr.Report.DNS {
		t.Fatalf("report: %+v", pr.Report)
	}
	for _, id := range []string{"config_valid", "sockets_expected", "resolution", "dnssec_valid", "dnssec_bogus"} {
		if c, ok := pr.Report.Get(id); !ok || c.Status != Passed {
			t.Errorf("%s: %+v", id, c)
		}
	}
	if len(pr.Listeners) == 0 {
		t.Fatal("no listeners reported")
	}
	for _, c := range h.calls[before:] {
		for _, bad := range []string{"install", "restart", "reload", "-q update", "configure", "unpack"} {
			if strings.Contains(c, bad) {
				t.Fatalf("the probe ran %q", c)
			}
		}
	}
}

func TestProbeRefusesWithoutAReadyManagedInstallation(t *testing.T) {
	withMatrix(t, supported())
	_, r, s := newRole(t)
	if _, err := r.Probe(context.Background(), s); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("no installation: %v", err)
	}
	if _, err := r.Probe(context.Background(), nil); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("no spec: %v", err)
	}
}

func TestProbeSeesAFailureThatAppearedAfterTheLastCachedReport(t *testing.T) {
	withMatrix(t, supported())
	h, r, s := newRole(t)
	if _, err := converge(t, r, s); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.active = false
	h.mu.Unlock()
	pr, err := r.Probe(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	if pr.Report.Ready {
		t.Fatal("a stopped unbound was reported ready")
	}
	if c, _ := pr.Report.Get("process_running"); c.Status != Failed {
		t.Fatalf("process_running: %+v", c)
	}
}
