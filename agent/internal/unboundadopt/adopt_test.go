package unboundadopt

import (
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

	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/roles/unbound"
	"adguard-admin/agent/internal/unbounddisc"
)

const mainConf = `# operator main file
include: "/etc/unbound/unbound.conf.d/*.conf"
`

const operatorConf = `server:
    interface: 127.0.0.1
    interface: ::1
    num-threads: 2
    prefetch: no
    tls-port: 853
    tls-service-pem: "/etc/unbound/certs/dot.pem"
`

// harness is an operator-managed Unbound in a temp directory, with a scripted unbound-checkconf and systemctl.
type harness struct {
	t              *testing.T
	root           string
	state          string
	env            Env
	pid            int
	faultPID       bool   // a reload that restarts the service
	reloadingShows int    // how many `systemctl show` answers say "reloading" after a reload (-1: forever)
	coldStart      int    // that many probe queries time out before the first reload (a resolver that has just started)
	timeouts       int    // that many probe queries time out after a reload, then answer (-1: always)
	touchOnReload  string // a file a reload (wrongly) rewrites
	badAnswer      bool   // a signed name stops validating after the fragment
	reloads        int
	lb             bool
	fake           *execx.Fake
}

func newHarness(t *testing.T) *harness {
	h := &harness{t: t, root: t.TempDir(), state: t.TempDir(), pid: 1000}
	h.write("/etc/unbound/unbound.conf", mainConf)
	h.write("/etc/unbound/unbound.conf.d/10-operator.conf", operatorConf)
	h.write("/etc/unbound/certs/dot.pem", "CERT-BYTES")
	h.write("/var/lib/unbound/root.key", "TRUST")
	h.fake = &execx.Fake{Handler: h.handle}
	h.env = Env{Root: h.root, R: h.fake, StateDir: h.state, Discover: h.discover, Query: h.query, Sleep: func(time.Duration) {},
		Window: 4 * time.Second, Poll: 2 * time.Second, IsLoadBalancer: func() bool { return h.lb },
		Now: func() time.Time { return time.Date(2026, 12, 17, 3, 0, 0, 0, time.UTC) }}
	return h
}

func (h *harness) write(p, s string) {
	h.t.Helper()
	full := filepath.Join(h.root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(s), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) read(p string) string {
	b, err := os.ReadFile(filepath.Join(h.root, p))
	if err != nil {
		return "<missing>"
	}
	return string(b)
}

func (h *harness) real(p string) string {
	if strings.HasPrefix(p, "/etc/unbound") {
		return filepath.Join(h.root, p)
	}
	return p
}

// eval resolves the configuration the way Unbound does: files in include order, a single-valued option takes its last value.
func (h *harness) eval(path string) map[string][]string {
	vals := map[string][]string{}
	var visit func(p string)
	visit = func(p string) {
		b, err := os.ReadFile(h.real(p))
		if err != nil {
			return
		}
		for _, l := range strings.Split(string(b), "\n") {
			if ps := includePatterns(l); len(ps) > 0 {
				m, _ := filepath.Glob(h.real(ps[0]))
				sort.Strings(m)
				for _, f := range m {
					visit(f)
				}
				continue
			}
			for _, s := range scanSettings(p, l) {
				if multiValued[s.Key] {
					vals[s.Key] = append(vals[s.Key], s.Value)
				} else {
					vals[s.Key] = []string{s.Value}
				}
			}
		}
	}
	visit(path)
	return vals
}

var defaults = map[string]string{"prefetch": "no", "msg-cache-size": "4194304", "verbosity": "1", "qname-minimisation": "yes", "hide-identity": "no"}

func (h *harness) value(path, opt string) string {
	v := h.eval(path)[opt]
	if len(v) == 0 {
		return defaults[opt]
	}
	if a, ok := Allowed[opt]; ok {
		if c, err := a.canon(v[len(v)-1]); err == nil {
			return c
		}
	} else if c, _, err := checkValue(opt, v[len(v)-1]); err == nil {
		return c
	}
	return v[len(v)-1]
}

func (h *harness) handle(name string, args []string) execx.Result {
	switch name {
	case "unbound-checkconf":
		path := args[len(args)-1]
		b, _ := os.ReadFile(h.real(path))
		all := string(b)
		if m, _ := filepath.Glob(filepath.Join(filepath.Dir(h.real(path)), "unbound.conf.d", "*")); len(m) > 0 {
			for _, f := range m {
				c, _ := os.ReadFile(f)
				all += string(c)
			}
		}
		if len(args) == 3 && args[0] == "-o" {
			return execx.Result{Stdout: h.value(path, args[1]) + "\n"}
		}
		if strings.Contains(all, "BAD") {
			return execx.Result{Stderr: "unbound-checkconf: fatal error: bad option\n", Err: errors.New("exit 1")}
		}
		return execx.Result{Stdout: "unbound-checkconf: no errors in " + path + "\n"}
	case "systemctl":
		switch args[0] {
		case "show":
			state := "active"
			if h.reloads > 0 && h.reloadingShows != 0 {
				state = "reloading"
				if h.reloadingShows > 0 {
					h.reloadingShows--
				}
			}
			return execx.Result{Stdout: fmt.Sprintf("ActiveState="+state+"\nMainPID=%d\nActiveEnterTimestamp=Wed 2026-12-16 10:00:00 UTC\n", h.pid)}
		case "reload":
			h.reloads++
			if h.touchOnReload != "" && h.reloads == 1 {
				h.write(h.touchOnReload, "TOUCHED")
			}
			if h.faultPID && strings.Contains(h.read(FragmentPath), "server:") {
				h.pid++
			}
		}
	}
	return execx.Result{}
}

func (h *harness) discover(context.Context) unbounddisc.Observation {
	o := unbounddisc.Observation{State: "discovered_unmanaged"}
	o.Config.Validation.Valid = true
	files, _ := h.env.walk()
	for _, f := range files {
		o.Config.Files = append(o.Config.Files, unbounddisc.File{Path: f.Path, SHA256: sha([]byte(f.Text))})
	}
	o.Config.Effective = map[string][]string{}
	for _, k := range []string{"prefetch", "msg-cache-size", "verbosity", "num-threads", "interface"} {
		if v := h.eval(MainConfig)[k]; len(v) > 0 {
			o.Config.Effective[k] = v
		}
		if k == "prefetch" || k == "msg-cache-size" || k == "verbosity" {
			o.Config.Effective[k] = []string{h.value(MainConfig, k)}
		}
	}
	o.Listeners = []unbounddisc.Listener{{Address: "127.0.0.1", Port: 53, Proto: "udp", Role: "plain"}, {Address: "::1", Port: 53, Proto: "tcp", Role: "plain"},
		{Address: "127.0.0.1", Port: 853, Proto: "tcp", Role: "tls"}}
	o.Certificates = []unbounddisc.Cert{{Role: "tls-service-pem", Path: "/etc/unbound/certs/dot.pem", Exists: true, SHA256: sha([]byte(h.read("/etc/unbound/certs/dot.pem"))), SerialHex: "01"}}
	o.Service = unbounddisc.Service{MainPID: h.pid, ActiveEnterTimestamp: "Wed 2026-12-16 10:00:00 UTC"}
	o.DiscoveryHash = unbounddisc.Hash(o)
	return o
}

func (h *harness) query(_ context.Context, _, _ string, name string, _ bool) (unbound.Reply, error) {
	if name == "dnssec-failed.org" {
		return unbound.Reply{RCode: 2}, nil
	}
	if h.coldStart > 0 && h.reloads == 0 {
		h.coldStart--
		return unbound.Reply{}, os.ErrDeadlineExceeded // a real timeout (R6.3 C4 corrective: modified historical test, the fake now fails the way the network does)
	}
	if h.timeouts != 0 && h.reloads > 0 {
		if h.timeouts > 0 {
			h.timeouts--
		}
		return unbound.Reply{}, os.ErrDeadlineExceeded
	}
	if h.badAnswer && strings.Contains(h.read(FragmentPath), "server:") {
		return unbound.Reply{RCode: 2}, nil
	}
	return unbound.Reply{RCode: 0, AD: true, Answers: 1}, nil
}

// tree is a hash of every file under the root, used to prove what did and did not change.
func (h *harness) tree() map[string]string {
	out := map[string]string{}
	_ = filepath.WalkDir(h.root, func(p string, d os.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			b, _ := os.ReadFile(p)
			out[strings.TrimPrefix(p, h.root)] = sha(b)
		}
		return nil
	})
	return out
}

func (h *harness) fragReq(opts map[string]string) Request {
	return Request{Level: LevelFragment, Options: opts}
}

func (h *harness) approve(t *testing.T, req Request) Request {
	t.Helper()
	pv, err := h.env.Preview(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(pv.Refusals) > 0 {
		t.Fatalf("unexpected refusals: %v", pv.Refusals)
	}
	req.ObservedHash, req.PreviewHash, req.ApprovedBy = pv.ObservedHash, pv.PreviewHash, "admin"
	return req
}

func operatorFiles(h *harness) map[string]string {
	t := h.tree()
	delete(t, FragmentPath)
	return t
}

func TestPreviewWritesNothingAndShowsTheExactChange(t *testing.T) {
	h := newHarness(t)
	before := h.tree()
	pv, err := h.env.Preview(context.Background(), h.fragReq(map[string]string{"msg-cache-size": "64m", "prefetch": "yes", "verbosity": "1"}))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, o := range pv.Options {
		got[o.Name] = o.Status
	}
	// prefetch is set by the operator to no: that is a conflict, not a silent override
	if got["msg-cache-size"] != "new" || got["verbosity"] != "same" {
		t.Fatalf("statuses %v", got)
	}
	if got["prefetch"] != "conflict" {
		t.Fatalf("an operator value must be a conflict until approved: %v", got)
	}
	if len(pv.Refusals) == 0 && pv.Fragment == "" {
		t.Fatal("no fragment")
	}
	after := h.tree()
	if fmt.Sprint(before) != fmt.Sprint(after) {
		t.Fatalf("a preview changed the host:\n%v\n%v", before, after)
	}
	if h.reloads != 0 {
		t.Fatal("a preview reloaded Unbound")
	}
	if entries, _ := os.ReadDir(h.state); len(entries) != 0 {
		t.Fatalf("a preview left files behind: %v", entries)
	}
}

func TestConflictBlocksUntilTheOverrideIsApproved(t *testing.T) {
	h := newHarness(t)
	req := h.fragReq(map[string]string{"prefetch": "yes"})
	pv, _ := h.env.Preview(context.Background(), req)
	if len(pv.Refusals) == 0 || !strings.Contains(pv.Refusals[0], "10-operator.conf:5") {
		t.Fatalf("want a conflict naming file and line: %v", pv.Refusals)
	}
	req.Override = map[string]bool{"prefetch": true}
	pv, _ = h.env.Preview(context.Background(), req)
	if len(pv.Refusals) != 0 || pv.Options[0].Status != "override" {
		t.Fatalf("override: %v %v", pv.Refusals, pv.Options)
	}
}

func TestApplyKeepsEveryOperatorFileByteForByteAndReloadsOnce(t *testing.T) {
	h := newHarness(t)
	op := operatorFiles(h)
	req := h.approve(t, h.fragReq(map[string]string{"msg-cache-size": "64m", "hide-version": "yes"}))
	res, err := h.env.Apply(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if res.State != StateFragment || !res.Changed || len(res.Problems) != 0 {
		t.Fatalf("%+v", res)
	}
	if fmt.Sprint(op) != fmt.Sprint(operatorFiles(h)) {
		t.Fatal("an operator file changed")
	}
	if h.reloads != 1 || h.pid != 1000 {
		t.Fatalf("reloads %d pid %d", h.reloads, h.pid)
	}
	frag := h.read(FragmentPath)
	if !strings.HasPrefix(frag, Marker) || !strings.Contains(frag, "msg-cache-size: 64m") || !strings.Contains(frag, "hide-version: yes") {
		t.Fatalf("fragment:\n%s", frag)
	}
	if st, _ := os.Stat(filepath.Join(h.root, FragmentPath)); st.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", st.Mode())
	}
	if res.Backup.Files == 0 || res.Backup.SHA256 == "" {
		t.Fatalf("backup %+v", res.Backup)
	}
	if err := verifyBackupFile(res.Backup.Path); err != nil {
		t.Fatal(err)
	}
	st := h.env.Status(context.Background())
	if st.State != StateFragment || len(st.Reasons) != 0 {
		t.Fatalf("status %+v", st)
	}
}

func verifyBackupFile(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var m manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, x := range m.Entries {
		seen[x.Path] = true
	}
	for _, want := range []string{"/etc/unbound/unbound.conf", "/etc/unbound/unbound.conf.d/10-operator.conf", "/etc/unbound/certs/dot.pem"} {
		if !seen[want] {
			return fmt.Errorf("the rollback record lacks %s", want)
		}
	}
	return nil
}

func TestStaleApprovalIsRefusedWhenTheOperatorChangesAFile(t *testing.T) {
	h := newHarness(t)
	req := h.approve(t, h.fragReq(map[string]string{"msg-cache-size": "64m"}))
	h.write("/etc/unbound/unbound.conf.d/10-operator.conf", operatorConf+"    verbosity: 2\n")
	before := h.tree()
	if _, err := h.env.Apply(context.Background(), req); !errors.Is(err, ErrStale) {
		t.Fatalf("want stale, got %v", err)
	}
	if fmt.Sprint(before) != fmt.Sprint(h.tree()) || h.reloads != 0 {
		t.Fatal("a stale approval changed the host")
	}
}

func TestStaleApprovalWhenThePreviewIsTamperedWith(t *testing.T) {
	h := newHarness(t)
	req := h.approve(t, h.fragReq(map[string]string{"msg-cache-size": "64m"}))
	req.Options = map[string]string{"msg-cache-size": "128m"}
	if _, err := h.env.Apply(context.Background(), req); !errors.Is(err, ErrStale) {
		t.Fatalf("want stale, got %v", err)
	}
	req = h.approve(t, h.fragReq(map[string]string{"msg-cache-size": "64m"}))
	req.PreviewHash = strings.Repeat("0", 64)
	if _, err := h.env.Apply(context.Background(), req); !errors.Is(err, ErrStale) {
		t.Fatalf("want stale, got %v", err)
	}
}

func TestRefusals(t *testing.T) {
	cases := []struct {
		name string
		prep func(h *harness)
		opts map[string]string
		want string
	}{
		{"an option that needs a restart", nil, map[string]string{"num-threads": "4"}, "not available in this release"},
		{"a listener", nil, map[string]string{"interface": "0.0.0.0"}, "accumulates"},
		{"a bad value", nil, map[string]string{"msg-cache-size": "lots"}, "must be a size"},
		{"an injected line", nil, map[string]string{"verbosity": "1\ninterface: 0.0.0.0"}, "characters that are not allowed"},
		{"a load balancer", func(h *harness) { h.lb = true }, map[string]string{"verbosity": "2"}, "load balancer"},
		{"a managed installation", func(h *harness) { h.write(ManagedFragmentPath, "x") }, map[string]string{"verbosity": "2"}, "already managed"},
		{"a managed record", func(h *harness) { _ = os.WriteFile(filepath.Join(h.state, "install.json"), []byte("{}"), 0o600) }, map[string]string{"verbosity": "2"}, "managed (installed"},
		{"a foreign fragment", func(h *harness) { h.write(FragmentPath, "server:\n") }, map[string]string{"verbosity": "2"}, "was not written by AdGuard Admin"},
		{"not included", func(h *harness) { h.write("/etc/unbound/unbound.conf", "include: \"/etc/unbound/other/*.conf\"\n") }, map[string]string{"verbosity": "2"}, "no include line"},
		{"a later operator setting", func(h *harness) {
			h.write("/etc/unbound/unbound.conf", mainConf+"server:\n    verbosity: 3\n")
		}, map[string]string{"verbosity": "2"}, "conflicts"},
		{"nothing to write", nil, map[string]string{"prefetch": "no"}, "nothing to write"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			if c.prep != nil {
				c.prep(h)
			}
			req := h.fragReq(c.opts)
			req.Override = map[string]bool{"verbosity": true}
			pv, err := h.env.Preview(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			joined := strings.Join(pv.Refusals, " | ")
			if c.name == "a later operator setting" {
				// the override is approved, yet the later setting still wins: the staged check refuses
				joined = strings.Join(pv.Refusals, " | ")
				c.want = "later setting wins"
			}
			if !strings.Contains(joined, c.want) {
				t.Fatalf("want %q in %q", c.want, joined)
			}
			req.ObservedHash, req.PreviewHash, req.ApprovedBy = pv.ObservedHash, pv.PreviewHash, "admin"
			before := h.tree()
			if _, err := h.env.Apply(context.Background(), req); err == nil {
				t.Fatal("apply must refuse")
			}
			if fmt.Sprint(before) != fmt.Sprint(h.tree()) {
				t.Fatal("a refused apply changed the host")
			}
		})
	}
}

func TestAReloadThatRestartsTheServiceIsRolledBack(t *testing.T) {
	h := newHarness(t)
	h.faultPID = true
	op := operatorFiles(h)
	req := h.approve(t, h.fragReq(map[string]string{"msg-cache-size": "64m"}))
	res, err := h.env.Apply(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if res.State != StateRecovered || !res.RolledBack || len(res.Problems) == 0 {
		t.Fatalf("%+v", res)
	}
	if h.read(FragmentPath) != "<missing>" {
		t.Fatal("the fragment was not removed")
	}
	if fmt.Sprint(op) != fmt.Sprint(operatorFiles(h)) {
		t.Fatal("operator files changed")
	}
}

func TestATransientReloadingStateIsNotAChangeButAStuckOneIs(t *testing.T) {
	h := newHarness(t)
	h.reloadingShows = 2
	res, err := h.env.Apply(context.Background(), h.approve(t, h.fragReq(map[string]string{"msg-cache-size": "64m"})))
	if err != nil || res.State != StateFragment || res.RolledBack {
		t.Fatalf("a brief reloading state of the same process must pass: %v %+v", err, res)
	}
	h2 := newHarness(t)
	h2.reloadingShows = 3 // longer than the 2-poll window, then the restored state answers active
	res, err = h2.env.Apply(context.Background(), h2.approve(t, h2.fragReq(map[string]string{"msg-cache-size": "64m"})))
	if err != nil || !res.RolledBack {
		t.Fatalf("a service that stays in reloading must be rolled back: %v %+v", err, res)
	}
}

func TestAProbeThatTimesOutOnceIsAskedAgainButADeadResolverIsRolledBack(t *testing.T) {
	h := newHarness(t)
	h.timeouts = 1
	res, err := h.env.Apply(context.Background(), h.approve(t, h.fragReq(map[string]string{"msg-cache-size": "64m"})))
	if err != nil || res.RolledBack || res.State != StateFragment {
		t.Fatalf("one timeout must not undo a good change: %v %+v", err, res)
	}
	h2 := newHarness(t)
	h2.timeouts = 14 // the 2 cloudflare probes in each of the 7 rounds of the change; the restored resolver then answers
	res, err = h2.env.Apply(context.Background(), h2.approve(t, h2.fragReq(map[string]string{"msg-cache-size": "64m"})))
	if err != nil || !res.RolledBack {
		t.Fatalf("a resolver that stops answering must be rolled back: %v %+v", err, res)
	}
}

func TestADegradedAnswerRollsBack(t *testing.T) {
	h := newHarness(t)
	h.badAnswer = true
	req := h.approve(t, h.fragReq(map[string]string{"msg-cache-size": "64m"}))
	res, err := h.env.Apply(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if !res.RolledBack || !strings.Contains(strings.Join(res.Problems, " "), "cloudflare.com") {
		t.Fatalf("%+v", res)
	}
	if h.read(FragmentPath) != "<missing>" || h.reloads != 2 {
		t.Fatalf("fragment %q reloads %d", h.read(FragmentPath), h.reloads)
	}
}

func TestObserveWritesOnlyTheRecord(t *testing.T) {
	h := newHarness(t)
	before := h.tree()
	pv, _ := h.env.Preview(context.Background(), Request{Level: LevelObserve})
	if len(pv.Refusals) != 0 {
		t.Fatal(pv.Refusals)
	}
	res, err := h.env.Apply(context.Background(), Request{Level: LevelObserve, ObservedHash: pv.ObservedHash, PreviewHash: pv.PreviewHash, ApprovedBy: "admin"})
	if err != nil || res.State != StateObserved {
		t.Fatalf("%v %+v", err, res)
	}
	if fmt.Sprint(before) != fmt.Sprint(h.tree()) || h.reloads != 0 {
		t.Fatal("observe changed the host")
	}
	if pv, _ := h.env.Preview(context.Background(), Request{Level: LevelObserve, Options: map[string]string{"verbosity": "2"}}); len(pv.Refusals) == 0 {
		t.Fatal("observe takes no options")
	}
}

func TestStatusReportsDriftAndChangeWithoutRepairing(t *testing.T) {
	h := newHarness(t)
	req := h.approve(t, h.fragReq(map[string]string{"msg-cache-size": "64m"}))
	if _, err := h.env.Apply(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	h.write(FragmentPath, h.read(FragmentPath)+"    verbosity: 5\n")
	if st := h.env.Status(context.Background()); st.State != StateDrifted {
		t.Fatalf("%+v", st)
	}
	reloads := h.reloads
	h.write("/etc/unbound/unbound.conf.d/20-new.conf", "server:\n    verbosity: 2\n")
	if st := h.env.Status(context.Background()); st.State != StateDrifted && st.State != StateChanged {
		t.Fatalf("%+v", st)
	}
	if h.reloads != reloads {
		t.Fatal("status repaired something")
	}
}

func TestReleaseKeepsOrRemovesTheFragment(t *testing.T) {
	for _, remove := range []bool{false, true} {
		h := newHarness(t)
		req := h.approve(t, h.fragReq(map[string]string{"msg-cache-size": "64m"}))
		if _, err := h.env.Apply(context.Background(), req); err != nil {
			t.Fatal(err)
		}
		res, err := h.env.Release(context.Background(), Request{RemoveFragment: remove})
		if err != nil || res.State != StateReleased {
			t.Fatalf("%v %+v", err, res)
		}
		gone := h.read(FragmentPath) == "<missing>"
		if gone != remove {
			t.Fatalf("remove=%v but fragment gone=%v", remove, gone)
		}
		if remove && (!res.Changed || h.reloads != 2) {
			t.Fatalf("reloads %d", h.reloads)
		}
	}
}

func TestRollbackRestoresTheStateBeforeTheAdoption(t *testing.T) {
	h := newHarness(t)
	req := h.approve(t, h.fragReq(map[string]string{"msg-cache-size": "64m"}))
	if _, err := h.env.Apply(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	res, err := h.env.Rollback(context.Background(), Request{})
	if err != nil || res.State != StateRecovered || h.read(FragmentPath) != "<missing>" {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestAdoptingTwiceIsRefused(t *testing.T) {
	h := newHarness(t)
	req := h.approve(t, h.fragReq(map[string]string{"msg-cache-size": "64m"}))
	if _, err := h.env.Apply(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	pv, _ := h.env.Preview(context.Background(), h.fragReq(map[string]string{"verbosity": "2"}))
	if len(pv.Refusals) == 0 || !strings.Contains(strings.Join(pv.Refusals, " "), "already adopted") {
		t.Fatalf("%v", pv.Refusals)
	}
}

func TestACorruptBackupIsNotAccepted(t *testing.T) {
	h := newHarness(t)
	info, err := h.env.makeBackup("t1", []byte("server:\n    prefetch: yes\n"), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyBackup(info.Path, info.SHA256); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(info.Path)
	b[len(b)/2] ^= 0xff
	_ = os.WriteFile(info.Path, b, 0o600)
	if err := verifyBackup(info.Path, info.SHA256); err == nil {
		t.Fatal("a corrupt archive verified")
	}
}

func TestOptionHelpers(t *testing.T) {
	if c, err := sizeBytes("64m"); err != nil || c != "67108864" {
		t.Fatal(c, err)
	}
	if _, err := sizeBytes("1"); err == nil {
		t.Fatal("too small")
	}
	d := duplicates(scanSettings("a", "server:\n  verbosity: 1\n  verbosity: 2\n  interface: ::1\n  interface: 127.0.0.1\n  prefetch: yes\n  prefetch: yes\n"))
	if len(d) != 2 || d[0].Option != "interface" || d[0].Kind != "accumulates" || d[1].Kind != "last_wins" {
		t.Fatalf("%+v", d)
	}
}

// The manager reads these exact documents (backend/tests/test_c3_unbound_adopt.py loads them), so the two sides share one contract.
func TestContractGoldens(t *testing.T) {
	h := newHarness(t)
	req := h.fragReq(map[string]string{"msg-cache-size": "64m", "hide-version": "yes"})
	pv, err := h.env.Preview(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	conflict, _ := h.env.Preview(context.Background(), h.fragReq(map[string]string{"prefetch": "yes"}))
	req = h.approve(t, req)
	res, err := h.env.Apply(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	st := h.env.Status(context.Background())
	norm := func(v any) string {
		b, _ := json.MarshalIndent(v, "", "  ")
		out := strings.ReplaceAll(string(b), h.state, "/var/lib/adguard-admin/unbound")
		// the archive carries file times, so its hash differs from run to run; every other value is deterministic
		return strings.ReplaceAll(out, res.Backup.SHA256, "ARCHIVE-SHA256") + "\n"
	}
	for name, v := range map[string]any{"preview.golden.json": pv, "preview_conflict.golden.json": conflict, "apply_result.golden.json": res, "status.golden.json": st} {
		path := filepath.Join("testdata", name)
		if os.Getenv("UPDATE_GOLDEN") == "1" {
			if err := os.WriteFile(path, []byte(norm(v)), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(want) != norm(v) {
			t.Fatalf("%s differs from the contract document; if the change is intended, regenerate with UPDATE_GOLDEN=1 and update the manager side", name)
		}
	}
}

// The rollback record never holds operator file content: a private key on the host must not be copied anywhere under the state directory.
func TestTheRollbackRecordNeverCopiesAPrivateKey(t *testing.T) {
	h := newHarness(t)
	const secret = "-----BEGIN PRIVATE KEY-----\nSECRET-MARKER-7f3a\n-----END PRIVATE KEY-----\n"
	h.write("/etc/unbound/certs/local-ca.key", secret)
	h.write("/etc/unbound/certs/unbound.key", secret)
	req := h.approve(t, h.fragReq(map[string]string{"msg-cache-size": "64m"}))
	res, err := h.env.Apply(context.Background(), req)
	if err != nil || res.State != StateFragment {
		t.Fatalf("%v %+v", err, res)
	}
	if _, err := h.env.Release(context.Background(), Request{RemoveFragment: true}); err != nil {
		t.Fatal(err)
	}
	n := 0
	_ = filepath.WalkDir(h.state, func(p string, d os.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			n++
			b, _ := os.ReadFile(p)
			if strings.Contains(string(b), "SECRET-MARKER") {
				t.Errorf("key material found in %s", p)
			}
		}
		return nil
	})
	if n == 0 {
		t.Fatal("nothing was written under the state directory")
	}
	b, _ := os.ReadFile(res.Backup.Path)
	if !strings.Contains(string(b), "/etc/unbound/certs/local-ca.key") || strings.Contains(string(b), "SECRET") {
		t.Fatal("the manifest must list the key by path and hash only")
	}
}

func TestRecoveryFromTheRollbackRecord(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	op := operatorFiles(h)
	res, err := h.env.Apply(ctx, h.approve(t, h.fragReq(map[string]string{"msg-cache-size": "64m"})))
	if err != nil || res.State != StateFragment {
		t.Fatalf("%v %+v", err, res)
	}
	// the last-known-good copy is gone: recovery must work from the record alone
	_ = os.Remove(h.env.lkgPath())
	rb, err := h.env.Rollback(ctx, Request{})
	if err != nil || !rb.RolledBack || h.read(FragmentPath) != "<missing>" {
		t.Fatalf("%v %+v fragment %q", err, rb, h.read(FragmentPath))
	}
	if fmt.Sprint(op) != fmt.Sprint(operatorFiles(h)) {
		t.Fatal("operator files changed")
	}
}

func TestRollbackRemovesOnlyTheFragmentAndReportsAnOperatorFileThatDiffers(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	if _, err := h.env.Apply(ctx, h.approve(t, h.fragReq(map[string]string{"msg-cache-size": "64m"}))); err != nil {
		t.Fatal(err)
	}
	h.write("/etc/unbound/unbound.conf.d/20-added-later.conf", "server:\n    verbosity: 1\n")
	rb, err := h.env.Rollback(ctx, Request{})
	if err != nil || !rb.RolledBack || h.read(FragmentPath) != "<missing>" {
		t.Fatalf("%v %+v", err, rb)
	}
	if len(rb.Problems) != 1 || !strings.Contains(rb.Problems[0], "20-added-later.conf is new") {
		t.Fatalf("the difference must be reported: %+v", rb.Problems)
	}
	if h.read("/etc/unbound/unbound.conf.d/20-added-later.conf") == "<missing>" {
		t.Fatal("an operator file was removed")
	}
}

func TestAnOperatorFileChangedByTheChangeItselfIsCaught(t *testing.T) {
	h := newHarness(t)
	h.touchOnReload = "/etc/default/unbound"
	res, err := h.env.Apply(context.Background(), h.approve(t, h.fragReq(map[string]string{"msg-cache-size": "64m"})))
	if err != nil || !res.RolledBack || h.read(FragmentPath) != "<missing>" || !strings.Contains(strings.Join(res.Problems, " "), "differ from the rollback record") {
		t.Fatalf("%v %+v", err, res)
	}
}

// Found by the real-daemon harness: Unbound itself rewrites /var/lib/unbound/root.key, which must never be mistaken for an operator change.
func TestTheDaemonsOwnStateIsNotAnOperatorFile(t *testing.T) {
	h := newHarness(t)
	h.touchOnReload = "/var/lib/unbound/root.key"
	res, err := h.env.Apply(context.Background(), h.approve(t, h.fragReq(map[string]string{"msg-cache-size": "64m"})))
	if err != nil || res.State != StateFragment || res.RolledBack {
		t.Fatalf("%v %+v", err, res)
	}
}

// A resolver that has only just started can miss its first probes; if those were then dropped from the comparison, a later regression would go unseen.
func TestAColdResolverIsNotDroppedFromTheBeforePicture(t *testing.T) {
	h := newHarness(t)
	h.coldStart = 2
	h.badAnswer = true
	res, err := h.env.Apply(context.Background(), h.approve(t, h.fragReq(map[string]string{"msg-cache-size": "64m"})))
	if err != nil || !res.RolledBack {
		t.Fatalf("a degraded answer after the change must be caught even when the resolver was cold before it: %v %+v", err, res)
	}
}
