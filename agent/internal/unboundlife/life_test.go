package unboundlife

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"adguard-admin/agent/internal/roles/unbound"
)

// ---- scripted host -------------------------------------------------------------------------------------------------------------------

type host struct {
	t        *testing.T
	root     string
	calls    []string
	verified bool // what Verify answers
	// package state: the whole inventory, including packages that have nothing to do with Unbound
	installed  map[string]string
	candidate  map[string]string
	archive    map[string][]string // versions the archive still offers
	held       []string
	simExtra   []string // extra lines every install/remove simulation prints
	failUpdate bool     // the upgrade command fails after unpacking
	sideEffect func(h *host)
	active     bool
	failVerify func(h *host) bool
	noRemove   bool // the last install carried --no-remove
	// configuration and sockets
	ifaces, stagedIfaces []string
	port, stagedPort     int
	ss                   string
	stagedInvalid        bool
	liveInvalid          bool
	downloadFails        bool
	states               map[string]string // dpkg status abbreviation per package; absent means a clean "ii "
}

func newHost(t *testing.T) (*host, Env) {
	root := t.TempDir()
	h := &host{t: t, root: root, verified: true, active: true, port: 5335, stagedPort: 53,
		ifaces: []string{"127.0.0.1", "::1"}, stagedIfaces: nil,
		ss: "tcp LISTEN 0 256 127.0.0.1:5335 0.0.0.0:* users:((\"unbound\",pid=1,fd=3))\nudp UNCONN 0 0 127.0.0.1:5335 0.0.0.0:* users:((\"unbound\",pid=1,fd=4))\n",
		installed: map[string]string{"unbound": "1.19.2-1ubuntu3.3", "unbound-anchor": "1.19.2-1ubuntu3.3", "dns-root-data": "2024071801~ubuntu0.24.04.1",
			"libc6": "2.39-0ubuntu8.3", "openssh-server": "1:9.6p1-3ubuntu13.5", "adguard-helper": "1.0"},
		candidate: map[string]string{"unbound": "1.19.2-1ubuntu3.12", "unbound-anchor": "1.19.2-1ubuntu3.12", "dns-root-data": "2024071801~ubuntu0.24.04.1"},
		archive: map[string][]string{"unbound": {"1.19.2-1ubuntu3.3", "1.19.2-1ubuntu3.12"}, "unbound-anchor": {"1.19.2-1ubuntu3.3", "1.19.2-1ubuntu3.12"},
			"dns-root-data": {"2024071801~ubuntu0.24.04.1"}}}
	for _, d := range []string{"etc/unbound/unbound.conf.d", "etc/apt/apt.conf.d", "var/lib/apt/lists", "etc/apt/preferences.d"} {
		must(t, os.MkdirAll(filepath.Join(root, d), 0o755))
	}
	write(t, root, "etc/unbound/unbound.conf", "include-toplevel: \"/etc/unbound/unbound.conf.d/*.conf\"\n")
	frag := unbound.Marker + "\nserver:\n    interface: 127.0.0.1\n"
	write(t, root, "etc/unbound/unbound.conf.d/90-adguard-admin.conf", frag)
	write(t, root, "etc/apt/apt.conf.d/20auto-upgrades", "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n")
	write(t, root, "etc/resolv.conf", "nameserver 127.0.0.1\n")
	state := filepath.Join(root, "state")
	rec := &unbound.Record{Version: 1, Phase: unbound.PhaseReady, Installed: []string{"unbound", "unbound-anchor", "dns-root-data"}, FragmentSHA: fileSHA([]byte(frag))}
	must(t, rec.Save(state))
	env := Env{SpecEnabled: func() bool { return false }, Root: root, R: h, StateDir: state, Sleep: func(time.Duration) {}, Window: time.Second, Poll: 500 * time.Millisecond}
	clock := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	env.Now = func() time.Time { clock = clock.Add(400 * time.Millisecond); return clock }
	env.Verify = func(ctx context.Context) Verification {
		if h.failVerify != nil && h.failVerify(h) {
			return Verification{Detail: "resolution failed"}
		}
		return Verification{Ready: h.verified, Detail: map[bool]string{true: "ok", false: "not ready"}[h.verified]}
	}
	return h, env
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, root, rel, s string) {
	t.Helper()
	must(t, os.MkdirAll(filepath.Dir(filepath.Join(root, rel)), 0o755))
	must(t, os.WriteFile(filepath.Join(root, rel), []byte(s), 0o644))
}

func (h *host) st(n string) string {
	if v, ok := h.states[n]; ok {
		return v
	}
	return "ii "
}

func (h *host) LookPath(string) (string, error) { return "", nil }
func (h *host) RunInput(ctx context.Context, _ []byte, name string, args ...string) ([]byte, []byte, error) {
	return h.Run(ctx, name, args...)
}

func (h *host) policyOut(n string) string {
	var b strings.Builder
	b.WriteString(n + ":\n  Installed: " + h.installed[n] + "\n  Candidate: " + h.candidate[n] + "\n  Version table:\n")
	for i := len(h.archive[n]) - 1; i >= 0; i-- {
		v := h.archive[n][i]
		mark := "    "
		if v == h.installed[n] {
			mark = "***"
		}
		b.WriteString(" " + mark + " " + v + " 500\n")
		if v == h.candidate[n] && v != h.installed[n] {
			b.WriteString("        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages\n")
		} else {
			b.WriteString("        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages\n")
		}
		if v == h.installed[n] {
			b.WriteString("        100 /var/lib/dpkg/status\n")
		}
	}
	return b.String()
}

func (h *host) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	h.calls = append(h.calls, name+" "+strings.Join(args, " "))
	cwd := ""
	if name == "env" {
		i := 0
		for i < len(args) {
			if args[i] == "-C" {
				cwd = args[i+1]
				i += 2
			} else if strings.Contains(args[i], "=") {
				i++
			} else {
				break
			}
		}
		name, args = args[i], args[i+1:]
	}
	switch name {
	case "apt-mark":
		return []byte(strings.Join(h.held, "\n")), nil, nil
	case "dpkg-query":
		for _, a := range args {
			if a == "unattended-upgrades" {
				return []byte("ii "), nil, nil
			}
		}
		var b strings.Builder
		if len(args) >= 3 && strings.Contains(args[2], "binary:Package") {
			names := make([]string, 0, len(h.installed))
			for n := range h.installed {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, n := range names {
				b.WriteString(n + "\t" + h.installed[n] + "\t" + h.st(n) + "\n")
			}
			return []byte(b.String()), nil, nil
		}
		for _, n := range []string{"unbound", "unbound-anchor", "dns-root-data", "libunbound8"} {
			if _, ok := h.installed[n]; ok {
				b.WriteString(n + "\t" + h.st(n) + "\n")
			}
		}
		return []byte(b.String()), nil, nil
	case "dpkg-deb":
		path := args[len(args)-3]
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, []byte("no such file"), err
		}
		n, v, _ := strings.Cut(strings.TrimSpace(string(b)), "=")
		return []byte("Package: " + n + "\nVersion: " + v + "\n"), nil, nil
	case "dpkg":
		return []byte("amd64\n"), nil, nil
	case "systemctl":
		switch args[0] {
		case "is-enabled":
			return []byte("enabled\n"), nil, nil
		case "is-active":
			if h.active {
				return []byte("active\n"), nil, nil
			}
			return []byte("inactive\n"), nil, errors.New("exit 3")
		case "stop":
			h.active = false
		case "start", "restart", "reload", "reload-or-restart":
			h.active = true
		}
		return nil, nil, nil
	case "fuser":
		return nil, nil, errors.New("exit 1")
	case "ss":
		return []byte(h.ss), nil, nil
	case "apt-cache":
		return []byte(h.policyOut(args[1])), nil, nil
	case "unbound-checkconf":
		return h.checkconf(args)
	case "apt-get":
		return h.apt(args, cwd)
	}
	h.t.Fatalf("unexpected command %s %v", name, args)
	return nil, nil, nil
}

func (h *host) checkconf(args []string) ([]byte, []byte, error) {
	staged := false
	opt := ""
	for i, a := range args {
		if a == "-o" {
			opt = args[i+1]
		}
	}
	if len(args) > 0 && strings.HasPrefix(args[len(args)-1], "/") && args[len(args)-1] != opt {
		staged = true
	}
	if opt == "" {
		if (staged && h.stagedInvalid) || (!staged && h.liveInvalid) {
			return nil, []byte("error: syntax error"), errors.New("exit 1")
		}
		return []byte("unbound-checkconf: no errors"), nil, nil
	}
	switch opt {
	case "interface":
		if staged {
			return []byte(strings.Join(h.stagedIfaces, "\n")), nil, nil
		}
		return []byte(strings.Join(h.ifaces, "\n")), nil, nil
	case "port":
		if staged {
			return []byte(fmt.Sprint(h.stagedPort)), nil, nil
		}
		return []byte(fmt.Sprint(h.port)), nil, nil
	case "tls-port":
		return []byte("853"), nil, nil
	}
	return nil, nil, errors.New("unknown option")
}

func (h *host) simLine(n, cur, to string) string {
	return "Inst " + n + " [" + cur + "] (" + to + " Ubuntu:24.04/noble-security [amd64])"
}

func (h *host) apt(args []string, cwd string) ([]byte, []byte, error) {
	var sim bool
	var verb string
	var specs []string
	h.noRemove = false
	for _, a := range args {
		switch {
		case a == "-s":
			sim = true
		case a == "--no-remove":
			h.noRemove = true
		case strings.HasPrefix(a, "-"):
		case a == "DPkg::Lock::Timeout=120" || strings.HasPrefix(a, "Dpkg::Options") || strings.HasPrefix(a, "APT::") || strings.HasPrefix(a, "Acquire::") || strings.HasPrefix(a, "Dpkg::Use-Pty"):
		case verb == "" && (a == "install" || a == "remove" || a == "update" || a == "upgrade" || a == "download"):
			verb = a
		case verb != "":
			specs = append(specs, a)
		}
	}
	switch verb {
	case "update":
		return nil, nil, nil
	case "download":
		if h.downloadFails {
			return nil, []byte("E: download failed"), errors.New("exit 100")
		}
		for _, s := range specs {
			n, v, _ := strings.Cut(s, "=")
			ok := false
			for _, a := range h.archive[n] {
				ok = ok || a == v
			}
			if !ok {
				return nil, []byte("E: Version '" + v + "' for '" + n + "' was not found"), errors.New("exit 100")
			}
			must(h.t, os.WriteFile(filepath.Join(cwd, n+"_"+v+"_amd64.deb"), []byte(n+"="+v), 0o644))
		}
		return nil, nil, nil
	case "install":
		var out strings.Builder
		type item struct{ n, v string }
		var items []item
		for _, s := range specs {
			if strings.HasPrefix(s, "/") {
				b, err := os.ReadFile(s)
				if err != nil {
					return nil, []byte("E: Unable to locate " + s), errors.New("exit 100")
				}
				n, v, _ := strings.Cut(string(b), "=")
				items = append(items, item{n, v})
				continue
			}
			n, v, _ := strings.Cut(s, "=")
			items = append(items, item{n, v})
		}
		for _, it := range items {
			if sim {
				out.WriteString(h.simLine(it.n, h.installed[it.n], it.v) + "\n")
				continue
			}
			if h.failUpdate && it.v == h.candidate[it.n] {
				h.installed[it.n] = it.v // the unpack happened, then the postinst failed
				if h.states == nil {
					h.states = map[string]string{}
				}
				h.states[it.n] = "iF " // dpkg leaves it half-configured
				return nil, []byte("dpkg: error processing"), errors.New("exit 100")
			}
			ok := false
			for _, a := range h.archive[it.n] {
				ok = ok || a == it.v
			}
			if !ok {
				return nil, []byte("E: Version '" + it.v + "' for '" + it.n + "' was not found"), errors.New("exit 100")
			}
			h.installed[it.n] = it.v
			delete(h.states, it.n)
		}
		if sim {
			for _, x := range h.simExtra {
				out.WriteString(x + "\n")
			}
		} else if h.sideEffect != nil {
			h.sideEffect(h)
		}
		return []byte(out.String()), nil, nil
	case "remove":
		var out strings.Builder
		for _, s := range specs {
			if sim {
				out.WriteString("Remv " + s + " [" + h.installed[s] + "]\n")
			} else {
				delete(h.installed, s)
			}
		}
		if sim {
			for _, x := range h.simExtra {
				out.WriteString(x + "\n")
			}
		} else if h.sideEffect != nil {
			h.sideEffect(h)
		}
		return []byte(out.String()), nil, nil
	}
	h.t.Fatalf("unexpected apt-get %v", args)
	return nil, nil, nil
}

func (h *host) forbidden() []string {
	var bad []string
	for _, c := range h.calls {
		c = strings.ReplaceAll(c, "Dpkg::Options::=--force-confold", "")
		for _, w := range []string{" upgrade", "dist-upgrade", "full-upgrade", "autoremove", "purge", "apt-mark hold", "apt-mark unhold", "apt-mark auto", "disable", "mask", "--force", "policy-rc.d"} {
			if strings.Contains(c, w) {
				bad = append(bad, c)
			}
		}
	}
	return bad
}

func (h *host) ran(sub string) bool {
	for _, c := range h.calls {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
}

func policyFiles(t *testing.T, root string) string {
	var b strings.Builder
	for _, d := range []string{"etc/apt/apt.conf.d", "etc/apt/preferences.d", "etc/resolv.conf"} {
		_ = filepath.WalkDir(filepath.Join(root, d), func(p string, de os.DirEntry, err error) error {
			if err == nil && !de.IsDir() {
				c, _ := os.ReadFile(p)
				b.WriteString(p + ":" + string(c) + "\n")
			}
			return nil
		})
		if c, err := os.ReadFile(filepath.Join(root, d)); err == nil {
			b.WriteString(d + ":" + string(c))
		}
	}
	return b.String()
}

func request(t *testing.T, env Env, kind, id string, mut func(*Request)) (*Op, bool, error) {
	pv, err := env.Preview(context.Background(), kind)
	must(t, err)
	r := Request{OperationID: id, Kind: kind, PreviewHash: pv.Hash, ApprovedBy: "admin", Confirm: pv.Confirm}
	if mut != nil {
		mut(&r)
	}
	return env.Begin(context.Background(), r)
}

// ---- tests ---------------------------------------------------------------------------------------------------------------------------

func TestParsePolicy(t *testing.T) {
	out := `unbound:
  Installed: 1.19.2-1ubuntu3.3
  Candidate: 1.19.2-1ubuntu3.12
  Version table:
     1.19.2-1ubuntu3.12 500
        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages
        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
 *** 1.19.2-1ubuntu3.3 100
        100 /var/lib/dpkg/status
     1.19.2-1ubuntu3 500
        500 http://archive.ubuntu.com/ubuntu noble/main amd64 Packages
`
	p := ParsePolicy("unbound", out)
	if p.Installed != "1.19.2-1ubuntu3.3" || p.Candidate != "1.19.2-1ubuntu3.12" || !p.Security || !p.NeedsUpdate() {
		t.Fatalf("%+v", p)
	}
	if p.fetchable("1.19.2-1ubuntu3.3") {
		t.Fatal("a version present only in the dpkg status file must not count as fetchable")
	}
	if !p.fetchable("1.19.2-1ubuntu3") {
		t.Fatal("a version in an archive must be fetchable")
	}
}

func TestUpdateAppliesExactVersionsOnlyAndVerifies(t *testing.T) {
	h, env := newHost(t)
	before := policyFiles(t, h.root)
	pv, _ := env.Preview(context.Background(), KindUpdate)
	if !pv.Allowed || !pv.Security || len(pv.Packages) != 2 {
		t.Fatalf("%+v", pv)
	}
	for _, p := range pv.Packages {
		if !p.Rollback.Available {
			t.Fatalf("rollback should be available: %+v", p)
		}
	}
	op, _, err := request(t, env, KindUpdate, "op-update-1", nil)
	must(t, err)
	op, err = env.Run(context.Background(), op.ID)
	must(t, err)
	if op.Outcome != OutDone {
		t.Fatalf("%+v", op)
	}
	if h.installed["unbound"] != "1.19.2-1ubuntu3.12" || h.installed["dns-root-data"] != "2024071801~ubuntu0.24.04.1" {
		t.Fatalf("%v", h.installed)
	}
	if !h.ran("install -y --only-upgrade --no-remove --no-install-recommends unbound=1.19.2-1ubuntu3.12 unbound-anchor=1.19.2-1ubuntu3.12") {
		t.Fatalf("calls: %v", h.calls)
	}
	if bad := h.forbidden(); len(bad) > 0 {
		t.Fatalf("forbidden commands: %v", bad)
	}
	if after := policyFiles(t, h.root); after != before {
		t.Fatal("OS update policy or resolver files changed")
	}
}

func TestUpdateIsNeverGeneralAndNeverTouchesHolds(t *testing.T) {
	h, env := newHost(t)
	h.simExtra = []string{"Inst libc6 [2.39-0ubuntu8.3] (2.39-0ubuntu8.6 Ubuntu:24.04/noble-updates [amd64])"}
	pv, _ := env.Preview(context.Background(), KindUpdate)
	if pv.Allowed || !strings.Contains(strings.Join(pv.Refusals, " "), "not a general upgrade") {
		t.Fatalf("%+v", pv)
	}
	h.simExtra = []string{"Remv libfoo [1]"}
	if pv, _ = env.Preview(context.Background(), KindUpdate); pv.Allowed {
		t.Fatal("a removal must be refused")
	}
	h.simExtra = nil
	h.held = []string{"unbound"}
	pv, _ = env.Preview(context.Background(), KindUpdate)
	if pv.Allowed || !strings.Contains(strings.Join(pv.Refusals, " "), "on hold") {
		t.Fatalf("%+v", pv)
	}
	if !strings.Contains(strings.Join(pv.Warnings, " "), "holds are never changed") {
		t.Fatal("holds must be reported")
	}
	_, _, err := env.Begin(context.Background(), Request{OperationID: "op-held-0001", Kind: KindUpdate, PreviewHash: pv.Hash, ApprovedBy: "a"})
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("%v", err)
	}
	if h.ran("apt-get") && h.ran("install -y") {
		t.Fatal("nothing may be installed")
	}
	if bad := h.forbidden(); len(bad) > 0 {
		t.Fatal(bad)
	}
}

func TestStaleApprovalChangesNothing(t *testing.T) {
	h, env := newHost(t)
	pv, _ := env.Preview(context.Background(), KindUpdate)
	h.candidate["unbound"] = "1.19.2-1ubuntu3.13" // the archive moved after the preview
	h.archive["unbound"] = append(h.archive["unbound"], "1.19.2-1ubuntu3.13")
	_, _, err := env.Begin(context.Background(), Request{OperationID: "op-stale-0001", Kind: KindUpdate, PreviewHash: pv.Hash, ApprovedBy: "a"})
	if !errors.Is(err, ErrStale) {
		t.Fatalf("%v", err)
	}
	if h.ran("install -y") {
		t.Fatal("a stale approval installed something")
	}
	// a changed configuration also makes the approval stale
	pv, _ = env.Preview(context.Background(), KindUpdate)
	write(t, h.root, "etc/unbound/unbound.conf.d/50-local.conf", "server:\n  verbosity: 2\n")
	if _, _, err = env.Begin(context.Background(), Request{OperationID: "op-stale-0002", Kind: KindUpdate, PreviewHash: pv.Hash, ApprovedBy: "a"}); !errors.Is(err, ErrStale) {
		t.Fatalf("%v", err)
	}
}

func TestOperationIDIsIdempotent(t *testing.T) {
	h, env := newHost(t)
	op, existing, err := request(t, env, KindUpdate, "op-idem-0001", nil)
	must(t, err)
	if existing {
		t.Fatal()
	}
	_, err = env.Run(context.Background(), op.ID)
	must(t, err)
	n := len(h.calls)
	op2, existing, err := env.Begin(context.Background(), Request{OperationID: "op-idem-0001", Kind: KindUpdate, PreviewHash: op.Request.PreviewHash, ApprovedBy: "a"})
	must(t, err)
	if !existing || op2.Outcome != OutDone {
		t.Fatalf("%+v", op2)
	}
	if _, err = env.Run(context.Background(), op.ID); err != nil || len(h.calls) != n {
		t.Fatal("a finished operation was run again")
	}
}

func TestFailedUpdateRollsBackPackagesWhenAvailable(t *testing.T) {
	h, env := newHost(t)
	h.failUpdate = true
	op, _, err := request(t, env, KindUpdate, "op-roll-0001", nil)
	must(t, err)
	op, _ = env.Run(context.Background(), op.ID)
	if op.Outcome != OutRolledBack || op.Rollback == nil || !op.Rollback.PackagesRestored || !op.Rollback.ConfigRestored || !op.Rollback.VerifiedAfter {
		t.Fatalf("%+v %+v", op, op.Rollback)
	}
	if h.installed["unbound"] != "1.19.2-1ubuntu3.3" {
		t.Fatalf("%v", h.installed)
	}
	if !h.ran("--allow-downgrades --no-remove --no-install-recommends") || !h.ran(".pkgs/unbound_1.19.2-1ubuntu3.3_amd64.deb") {
		t.Fatal(h.calls)
	}
}

func TestRollbackNotAvailableIsStatedAndConfigOnly(t *testing.T) {
	h, env := newHost(t)
	h.archive["unbound"] = []string{"1.19.2-1ubuntu3.12"} // the installed version is gone from the archive
	h.archive["unbound-anchor"] = []string{"1.19.2-1ubuntu3.12"}
	pv, _ := env.Preview(context.Background(), KindUpdate)
	for _, p := range pv.Packages {
		if p.Rollback.Available || !strings.Contains(p.Rollback.Detail, "not available") {
			t.Fatalf("%+v", p)
		}
	}
	if !strings.Contains(pv.PackageRoll, "not available") || len(pv.Warnings) == 0 {
		t.Fatalf("%+v", pv)
	}
	h.failVerify = func(h *host) bool {
		n := 0
		for _, c := range h.calls {
			if strings.HasPrefix(c, "systemctl restart") {
				n++
			}
		}
		return h.installed["unbound"] == "1.19.2-1ubuntu3.12" && n < 2
	} // fails right after the update, passes once the configuration is back
	op, _, err := request(t, env, KindUpdate, "op-nopkg-0001", nil)
	must(t, err)
	op, _ = env.Run(context.Background(), op.ID)
	if op.Outcome != OutConfigOnly || op.Rollback.PackagesRestored || h.installed["unbound"] != "1.19.2-1ubuntu3.12" {
		t.Fatalf("%+v %+v", op, op.Rollback)
	}
	if h.ran("--allow-downgrades") {
		t.Fatal("a downgrade was attempted although none was available")
	}
	if !strings.Contains(op.Detail, "stays installed") {
		t.Fatal(op.Detail)
	}
}

func TestRollbackThatDoesNotVerifyIsReportedFailedNotRolledBack(t *testing.T) {
	h, env := newHost(t)
	h.failUpdate = true
	h.failVerify = func(h *host) bool { return true } // nothing verifies, before or after
	op, _, err := request(t, env, KindUpdate, "op-bad-00001", nil)
	must(t, err)
	op, _ = env.Run(context.Background(), op.ID)
	if op.Outcome == OutRolledBack || op.Outcome == OutDone {
		t.Fatalf("a rollback that does not verify must not be called a success: %+v", op)
	}
	if !strings.Contains(op.Detail, "does not verify") {
		t.Fatal(op.Detail)
	}
}

func TestReleaseChangesNothingOnTheHost(t *testing.T) {
	h, env := newHost(t)
	before := policyFiles(t, h.root)
	conf, _ := os.ReadFile(filepath.Join(h.root, "etc/unbound/unbound.conf.d/90-adguard-admin.conf"))
	op, _, err := request(t, env, KindRelease, "op-release-01", nil)
	must(t, err)
	op, _ = env.Run(context.Background(), op.ID)
	if op.Outcome != OutDone {
		t.Fatalf("%+v", op)
	}
	if rec, _ := unbound.LoadRecord(env.StateDir); rec != nil {
		t.Fatal("the record must be archived")
	}
	ents, _ := os.ReadDir(filepath.Join(env.StateDir, "archive"))
	if len(ents) != 1 {
		t.Fatal("the record must be kept in the archive, not deleted")
	}
	for _, c := range h.calls {
		if strings.HasPrefix(c, "apt-get") || strings.Contains(c, "systemctl stop") || strings.Contains(c, "restart") || strings.Contains(c, "reload") {
			t.Fatalf("release ran %s", c)
		}
	}
	now, _ := os.ReadFile(filepath.Join(h.root, "etc/unbound/unbound.conf.d/90-adguard-admin.conf"))
	if string(now) != string(conf) || policyFiles(t, h.root) != before || !h.active {
		t.Fatal("release changed the host")
	}
	if pv, _ := env.Preview(context.Background(), KindRelease); pv.Allowed {
		t.Fatal("a second release must be refused")
	}
}

func TestRemoveConfigRemovesOnlyTheManagedFragment(t *testing.T) {
	h, env := newHost(t)
	write(t, h.root, "etc/unbound/unbound.conf.d/50-local.conf", "server:\n  verbosity: 2\n")
	op, _, err := request(t, env, KindRemoveConfig, "op-remcfg-001", nil)
	must(t, err)
	op, _ = env.Run(context.Background(), op.ID)
	if op.Outcome != OutDone {
		t.Fatalf("%+v", op)
	}
	if _, err := os.Stat(filepath.Join(h.root, "etc/unbound/unbound.conf.d/90-adguard-admin.conf")); !os.IsNotExist(err) {
		t.Fatal("fragment still there")
	}
	if _, err := os.Stat(filepath.Join(h.root, "etc/unbound/unbound.conf.d/50-local.conf")); err != nil {
		t.Fatal("an operator file was removed")
	}
	if h.ran("apt-get") && h.ran("remove") {
		t.Fatal("packages must not be touched")
	}
}

func TestRemoveConfigRefusals(t *testing.T) {
	h, env := newHost(t)
	write(t, h.root, "etc/unbound/unbound.conf.d/91-adguard-admin-dot.conf", "server:\n  tls-port: 8535\n")
	pv, _ := env.Preview(context.Background(), KindRemoveConfig)
	if pv.Allowed || !strings.Contains(strings.Join(pv.Refusals, " "), "disable DoT first") {
		t.Fatalf("%+v", pv)
	}
	os.Remove(filepath.Join(h.root, "etc/unbound/unbound.conf.d/91-adguard-admin-dot.conf"))
	write(t, h.root, "etc/unbound/unbound.conf.d/90-adguard-admin.conf", unbound.Marker+"\nserver:\n    verbosity: 5\n")
	pv, _ = env.Preview(context.Background(), KindRemoveConfig)
	if pv.Allowed || !strings.Contains(strings.Join(pv.Refusals, " "), "changed after") {
		t.Fatalf("%+v", pv)
	}
}

func TestRemoveConfigPutsFragmentBackWhenUnboundDoesNotRun(t *testing.T) {
	h, env := newHost(t)
	op, _, err := request(t, env, KindRemoveConfig, "op-remcfg-002", nil)
	must(t, err)
	orig := h.Run
	_ = orig
	h.active = true
	env.R = &deadAfterReload{host: h}
	op, _ = env.Run(context.Background(), op.ID)
	if op.Outcome != OutRolledBack {
		t.Fatalf("%+v", op)
	}
	if _, err := os.Stat(filepath.Join(h.root, "etc/unbound/unbound.conf.d/90-adguard-admin.conf")); err != nil {
		t.Fatal("fragment not put back")
	}
}

// deadAfterReload makes Unbound inactive after a reload, as if the default configuration did not start.
type deadAfterReload struct {
	*host
	restarted bool
}

func (d *deadAfterReload) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	if name == "systemctl" && args[0] == "restart" && !d.restarted {
		d.restarted = true
		d.host.calls = append(d.host.calls, name+" "+strings.Join(args, " "))
		d.host.active = false
		return nil, nil, nil
	}
	return d.host.Run(ctx, name, args...)
}

func TestUninstallRequiresTypedConfirmationAndRemovesOnlyRecordedPackages(t *testing.T) {
	h, env := newHost(t)
	rec, _ := unbound.LoadRecord(env.StateDir)
	rec.Installed = []string{"unbound", "unbound-anchor"} // dns-root-data was on the host before
	must(t, rec.Save(env.StateDir))
	before := policyFiles(t, h.root)
	_, _, err := request(t, env, KindUninstall, "op-uninst-001", func(r *Request) { r.Confirm = "yes" })
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("%v", err)
	}
	if h.ran("remove -y") {
		t.Fatal("removed without confirmation")
	}
	op, _, err := request(t, env, KindUninstall, "op-uninst-002", nil)
	must(t, err)
	op, _ = env.Run(context.Background(), op.ID)
	if op.Outcome != OutDone {
		t.Fatalf("%+v", op)
	}
	if _, ok := h.installed["unbound"]; ok {
		t.Fatal("unbound still installed")
	}
	if _, ok := h.installed["dns-root-data"]; !ok {
		t.Fatal("a pre-existing package was removed")
	}
	if bad := h.forbidden(); len(bad) > 0 {
		t.Fatal(bad)
	}
	if policyFiles(t, h.root) != before {
		t.Fatal("resolver or policy files changed")
	}
	if _, err := os.Stat(filepath.Join(op.Backup, "etc/unbound/unbound.conf")); err != nil {
		t.Fatal("no backup of the configuration")
	}
	if rec, _ := unbound.LoadRecord(env.StateDir); rec != nil {
		t.Fatal("record not archived")
	}
}

func TestUninstallRefusals(t *testing.T) {
	h, env := newHost(t)
	h.simExtra = []string{"Remv adguard-something [1]"}
	pv, _ := env.Preview(context.Background(), KindUninstall)
	if pv.Allowed || !strings.Contains(strings.Join(pv.Refusals, " "), "would also remove") {
		t.Fatalf("%+v", pv)
	}
	if !strings.Contains(strings.Join(pv.Warnings, " "), "resolv.conf points only at a loopback") {
		t.Fatalf("warnings: %v", pv.Warnings)
	}
	h.simExtra = nil
	rec, _ := unbound.LoadRecord(env.StateDir)
	rec.Installed = nil
	must(t, rec.Save(env.StateDir))
	pv, _ = env.Preview(context.Background(), KindUninstall)
	if pv.Allowed || !strings.Contains(strings.Join(pv.Refusals, " "), "nothing to uninstall") {
		t.Fatalf("%+v", pv)
	}
	must(t, os.Remove(filepath.Join(env.StateDir, "install.json")))
	pv, _ = env.Preview(context.Background(), KindUninstall)
	if pv.Allowed || !strings.Contains(strings.Join(pv.Refusals, " "), "made by AdGuard Admin") {
		t.Fatalf("an unmanaged installation must not be uninstallable: %+v", pv)
	}
	for _, k := range []string{KindUpdate, KindRelease, KindRemoveConfig} {
		if pv, _ = env.Preview(context.Background(), k); pv.Allowed {
			t.Fatalf("%s must be refused without a managed installation", k)
		}
	}
}

// Modified historical test (disclosed in docs/design/encrypted-dns-r63-c7.md section 20): before the second live run a valid recorded package outside the Unbound
// family made the whole uninstall refuse. Now such a package is kept and listed, and never removed; only a malformed name refuses (life_uninstall_deps_test.go).
func TestUninstallNeverRemovesARecordedPackageOutsideTheFamily(t *testing.T) {
	h, env := newHost(t)
	rec, _ := unbound.LoadRecord(env.StateDir)
	rec.Installed = []string{"unbound", "openssh-server"}
	must(t, rec.Save(env.StateDir))
	pv, _ := env.Preview(context.Background(), KindUninstall)
	if !pv.Allowed || len(pv.Remove) != 1 || pv.Remove[0] != "unbound" || len(pv.Retained) != 1 || pv.Retained[0].Name != "openssh-server" {
		t.Fatalf("%+v", pv)
	}
	op, _, err := request(t, env, KindUninstall, "op-foreign-001", nil)
	must(t, err)
	op, _ = env.Run(context.Background(), op.ID)
	if _, ok := h.installed["openssh-server"]; !ok || op.Outcome != OutDone {
		t.Fatalf("%+v", op)
	}
}

func TestBusyPackageSystemIsRefused(t *testing.T) {
	h, env := newHost(t)
	write(t, h.root, "var/lib/dpkg/lock-frontend", "")
	r := &fuserBusy{host: h}
	env.R = r
	pv, _ := env.Preview(context.Background(), KindUpdate)
	if pv.Allowed || !strings.Contains(strings.Join(pv.Refusals, " "), "in use by another process") {
		t.Fatalf("%+v", pv)
	}
	if _, _, err := env.CheckUpdates(context.Background(), true); !errors.Is(err, ErrRefused) {
		t.Fatalf("%v", err)
	}
}

type fuserBusy struct{ *host }

func (f *fuserBusy) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	if name == "fuser" {
		return []byte("1234"), nil, nil
	}
	return f.host.Run(ctx, name, args...)
}

func TestCheckUpdatesRunsAptUpdateOnlyWhenAsked(t *testing.T) {
	h, env := newHost(t)
	f, note, err := env.CheckUpdates(context.Background(), false)
	must(t, err)
	if h.ran("update") || !strings.Contains(note, "not refreshed") || len(f.Packages) != 3 {
		t.Fatalf("%v %s", h.calls, note)
	}
	if !f.Policy.UnattendedInstalled || f.Policy.UnattendedEnabled != "enabled" || f.Policy.Periodic["APT::Periodic::Unattended-Upgrade"] != "1" {
		t.Fatalf("%+v", f.Policy)
	}
	_, note, err = env.CheckUpdates(context.Background(), true)
	must(t, err)
	if !h.ran("update -q") {
		t.Fatal(h.calls)
	}
	if note != "the package index was refreshed" {
		t.Fatal(note)
	}
	if bad := h.forbidden(); len(bad) > 0 {
		t.Fatal(bad)
	}
}

func TestPackageNamesAreNeverFree(t *testing.T) {
	for _, n := range []string{"unbound", "libunbound8", "unbound-anchor", "dns-root-data"} {
		if !IsFamily(n) {
			t.Fatal(n)
		}
	}
	for _, n := range []string{"openssh-server", "unbound-evil;rm", "xunbound", "libc6", ""} {
		if IsFamily(n) {
			t.Fatal(n)
		}
	}
}

func TestInterruptedOperationIsSettledNotRepeated(t *testing.T) {
	h, env := newHost(t)
	op, _, err := request(t, env, KindUpdate, "op-intr-00001", nil)
	must(t, err)
	op.Phase = "installing"
	must(t, env.saveOp(op))
	n := len(h.calls)
	env.RecoverOps(context.Background())
	got, _ := env.Operation(op.ID)
	if got.Outcome != OutFailed || !strings.Contains(got.Detail, "was not repeated") {
		t.Fatalf("%+v", got)
	}
	for _, c := range h.calls[n:] {
		if strings.Contains(c, "install") || strings.Contains(c, "remove") {
			t.Fatalf("recovery ran %s", c)
		}
	}
}

func TestEndingActionsRefuseWhileTheDesiredStateStillAsksForUnbound(t *testing.T) {
	_, env := newHost(t)
	env.SpecEnabled = func() bool { return true }
	for _, k := range []string{KindRelease, KindRemoveConfig, KindUninstall} {
		pv, _ := env.Preview(context.Background(), k)
		if pv.Allowed || !strings.Contains(strings.Join(pv.Refusals, " "), "installed again") {
			t.Fatalf("%s: %+v", k, pv)
		}
	}
	env.SpecEnabled = nil // unknown counts as enabled
	if pv, _ := env.Preview(context.Background(), KindRelease); pv.Allowed {
		t.Fatal("unknown desired state must refuse")
	}
	if pv, _ := env.Preview(context.Background(), KindUpdate); !pv.Allowed {
		t.Fatalf("an update does not need the desired state off: %+v", pv)
	}
}

// The documents the manager's tests read. The manager's fake agent answers with exactly these, so the two sides cannot drift apart.
func TestContractDocuments(t *testing.T) {
	h, env := newHost(t)
	_ = h
	ctx := context.Background()
	pvUpdate, _ := env.Preview(ctx, KindUpdate)
	facts := env.Facts(ctx)
	facts.IndexCheckedAt = "2026-12-20T11:00:00Z" // the directory time of a temporary directory is not part of the contract
	op, _, err := request(t, env, KindUpdate, "op-golden-0001", nil)
	must(t, err)
	op, _ = env.Run(ctx, op.ID)
	op.Backup = "<backup>"
	// a second, failing update gives the rolled-back record
	h2, env2 := newHost(t)
	h2.failUpdate = true
	op2, _, err := request(t, env2, KindUpdate, "op-golden-0002", nil)
	must(t, err)
	op2, _ = env2.Run(ctx, op2.ID)
	op2.Backup = "<backup>"
	for i := range op2.PackageFiles {
		op2.PackageFiles[i] = strings.ReplaceAll(op2.PackageFiles[i], env2.Root, "<root>")
	}
	// no package rollback available
	h3, env3 := newHost(t)
	h3.archive["unbound"] = []string{"1.19.2-1ubuntu3.12"}
	h3.archive["unbound-anchor"] = []string{"1.19.2-1ubuntu3.12"}
	pvNoRoll, _ := env3.Preview(ctx, KindUpdate)
	_, env4 := newHost(t)
	pvUninstall, _ := env4.Preview(ctx, KindUninstall)
	for name, v := range map[string]any{
		"life_facts.golden.json": map[string]any{"facts": facts, "checked_at": "2026-12-20T12:00:00Z"}, "life_preview_update.golden.json": pvUpdate,
		"life_preview_update_no_rollback.golden.json": pvNoRoll, "life_preview_uninstall.golden.json": pvUninstall,
		"life_operation_done.golden.json": op, "life_operation_rolled_back.golden.json": op2} {
		b, _ := json.MarshalIndent(v, "", "  ")
		b = []byte(strings.ReplaceAll(string(b), strings.TrimPrefix(env.Root, ""), "<root>"))
		b = append(b, '\n')
		path := filepath.Join("testdata", name)
		if os.Getenv("UPDATE_GOLDEN") == "1" {
			must(t, os.MkdirAll("testdata", 0o755))
			must(t, os.WriteFile(path, b, 0o644))
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(want, b) {
			t.Fatalf("%s differs from the contract document; if the change is intended, regenerate with UPDATE_GOLDEN=1 and update the manager side", name)
		}
	}
}

// The interface iterates these lists; a null (a nil Go slice) would break it. They are always arrays.
func TestListsThePageIteratesAreNeverNull(t *testing.T) {
	_, env := newHost(t)
	env.R.(*host).held = nil
	ctx := context.Background()
	for _, k := range []string{KindUpdate, KindRelease, KindRemoveConfig, KindUninstall} {
		pv, _ := env.Preview(ctx, k)
		b, _ := json.Marshal(pv)
		for _, f := range []string{"refusals", "warnings", "steps"} {
			if strings.Contains(string(b), `"`+f+`":null`) {
				t.Fatalf("%s: %s is null: %s", k, f, b)
			}
		}
	}
	b, _ := json.Marshal(env.Facts(ctx))
	for _, f := range []string{"packages", "held", "apt_periodic"} {
		if strings.Contains(string(b), `"`+f+`":null`) {
			t.Fatalf("facts: %s is null: %s", f, b)
		}
	}
	// a host with no unattended-upgrades and no holds
	_, env2 := newHost(t)
	b, _ = json.Marshal(env2.Facts(ctx))
	if strings.Contains(string(b), ":null") {
		t.Fatalf("facts contain a null: %s", b)
	}
}
