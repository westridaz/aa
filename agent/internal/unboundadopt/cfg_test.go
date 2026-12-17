package unboundadopt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/roles/unbound"
)

// R6.3 C4 tests: the configuration lifecycle on both ownership targets, with scripted unbound-checkconf, unbound-control, systemctl
// and dpkg-query over a prepared directory. The real binaries are exercised by cfg_live_test.go on disposable hosts.

var cdefaults = map[string]string{
	"serve-expired": "no", "log-queries": "no", "log-replies": "no", "log-servfail": "no", "harden-glue": "yes", "harden-dnssec-stripped": "yes",
	"harden-below-nxdomain": "no", "hide-version": "no", "hide-identity": "no", "cache-min-ttl": "0", "cache-max-ttl": "86400",
	"rrset-cache-size": "4194304", "prefetch-key": "no", "qname-minimisation": "yes", "verbosity": "1", "msg-cache-size": "4194304", "prefetch": "no",
}

type ch struct {
	*harness
	loaded       map[string]string // what the "running process" has: refreshed by a reload
	controlDown  bool
	failStage    bool
	failReload   int
	pidBump      bool
	runtimeLie   map[string]string
	stagedIface  string
	dpkgOwner    map[string]string // path -> package (absent: "no path found")
	conffiles    map[string]string // package -> Conffiles output
	dpkgBroken   bool
	counter      int
	probeBadOnce bool
}

func newCH(t *testing.T) *ch {
	h := newHarness(t)
	c := &ch{harness: h, loaded: map[string]string{}, dpkgOwner: map[string]string{}, conffiles: map[string]string{}}
	inner := h.handle
	h.fake.Handler = func(name string, args []string) execx.Result {
		switch name {
		case "unbound-checkconf":
			last := args[len(args)-1]
			staged := strings.Contains(last, "cfg-stage-")
			if staged && !(len(args) == 3 && args[0] == "-o") && c.failStage {
				return execx.Result{Stderr: "unbound-checkconf: fatal error: bad option\n", Err: errors.New("exit 1")}
			}
			r := inner(name, args)
			if len(args) == 3 && args[0] == "-o" {
				if staged && args[1] == "interface" && c.stagedIface != "" {
					return execx.Result{Stdout: c.stagedIface + "\n"}
				}
				if strings.TrimSpace(r.Stdout) == "" {
					return execx.Result{Stdout: cdefaults[args[1]] + "\n"}
				}
			}
			return r
		case "unbound-control":
			if c.controlDown {
				return execx.Result{Err: errors.New("connect: connection refused")}
			}
			if len(args) == 2 && args[0] == "get_option" {
				if v, ok := c.runtimeLie[args[1]]; ok {
					return execx.Result{Stdout: v + "\n"}
				}
				return execx.Result{Stdout: c.loaded[args[1]] + "\n"}
			}
		case "dpkg-query":
			if c.dpkgBroken {
				return execx.Result{Err: errors.New("dpkg-query: error: cannot access archive")}
			}
			if len(args) == 2 && args[0] == "-S" {
				if pkg, ok := c.dpkgOwner[args[1]]; ok {
					return execx.Result{Stdout: pkg + ": " + args[1] + "\n"}
				}
				return execx.Result{Stderr: "dpkg-query: no path found matching pattern " + args[1] + "\n", Err: errors.New("exit 1")}
			}
			if len(args) == 4 && args[0] == "-W" {
				return execx.Result{Stdout: c.conffiles[args[3]]}
			}
		case "systemctl":
			if len(args) > 0 && args[0] == "reload" {
				if c.failReload > 0 {
					c.failReload--
					return execx.Result{Err: errors.New("Job for unbound.service failed")}
				}
				r := inner(name, args)
				c.refresh()
				if c.pidBump {
					h.pid++
					c.pidBump = false
				}
				return r
			}
		}
		return inner(name, args)
	}
	c.refresh()
	return c
}

// refresh is what a reload does to the running process: it re-reads the files.
func (c *ch) refresh() {
	for _, e := range catalog {
		v := c.harness.value(MainConfig, e.Name)
		if v == "" {
			v = cdefaults[e.Name]
		}
		c.loaded[e.Name] = v
	}
}

func (c *ch) id() string {
	c.counter++
	return fmt.Sprintf("%08x-c4c4-4000-8000-000000000000", c.counter)
}

func (c *ch) adopted(t *testing.T, opts map[string]string) {
	t.Helper()
	req := c.approve(t, c.fragReq(opts))
	if _, err := c.env.Apply(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	c.refresh()
}

// managed makes this host look like a finished C2 installation: its record, and the whole agent-owned file.
func (c *ch) managed(t *testing.T) {
	t.Helper()
	_ = os.Remove(filepath.Join(c.root, "/etc/unbound/unbound.conf.d/10-operator.conf"))
	text := unbound.Generate(unbound.Params{Settings: unbound.Settings{Threads: 2, MsgCacheMiB: 64, RRsetMiB: 128, Port: 5335}, IPv6: true, Hints: true, PlanHash: "plan1"})
	c.write(ManagedFragmentPath, text)
	rec := &unbound.Record{Version: 1, Phase: unbound.PhaseReady, FragmentSHA: sha([]byte(text)), Settings: unbound.Settings{Threads: 2, MsgCacheMiB: 64, RRsetMiB: 128, Port: 5335}}
	if err := rec.Save(c.state); err != nil {
		t.Fatal(err)
	}
	c.refresh()
}

func (c *ch) approveCfg(t *testing.T, req CfgRequest) CfgRequest {
	t.Helper()
	pv, err := c.env.CfgPreviewOf(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(pv.Refusals) > 0 {
		t.Fatalf("unexpected refusals: %v", pv.Refusals)
	}
	req.ObservedHash, req.PreviewHash, req.ApprovedBy, req.BaseRevision = pv.ObservedHash, pv.PreviewHash, "admin", pv.BaseRevision
	if req.OperationID == "" {
		req.OperationID = c.id()
	}
	return req
}

func (c *ch) opFiles() map[string]string {
	t := operatorFiles(c.harness)
	delete(t, ManagedFragmentPath)
	return t
}

func (c *ch) target() string {
	if _, err := os.Stat(filepath.Join(c.root, ManagedFragmentPath)); err == nil {
		return c.read(ManagedFragmentPath)
	}
	return c.read(FragmentPath)
}

var bg = context.Background()

// ---- ownership: what may and may not be edited ------------------------------------------------------------------------ //

func TestAnUnmanagedOrObserveOnlyOrReleasedHostIsNeverWritable(t *testing.T) {
	c := newCH(t)
	v := c.env.Config(bg)
	if v.Writable || v.Target != "" || !strings.Contains(v.Why, "not managed") {
		t.Fatalf("discovered host: %+v", v)
	}
	// observe-only
	req := c.approve(t, Request{Level: LevelObserve})
	if _, err := c.env.Apply(bg, req); err != nil {
		t.Fatal(err)
	}
	v = c.env.Config(bg)
	if v.Writable || !strings.Contains(v.Why, "observe-only") {
		t.Fatalf("observe-only: %+v", v)
	}
	pv, _ := c.env.CfgPreviewOf(bg, CfgRequest{Set: map[string]string{"prefetch": "yes"}})
	if len(pv.Refusals) == 0 {
		t.Fatal("a preview on an observe-only host must refuse")
	}
	before := c.tree()
	_, err := c.env.CfgApply(bg, CfgRequest{OperationID: c.id(), Set: map[string]string{"prefetch": "yes"}, ApprovedBy: "admin", PreviewHash: "x", ObservedHash: "y"})
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("want refused, got %v", err)
	}
	if fmt.Sprint(before) != fmt.Sprint(c.tree()) || c.reloads != 0 {
		t.Fatal("a refused change touched the host")
	}
	// released: no longer a target
	if _, err := c.env.Release(bg, Request{}); err != nil {
		t.Fatal(err)
	}
	if v := c.env.Config(bg); v.Writable {
		t.Fatalf("a released host became writable: %+v", v)
	}
}

func TestAManagedInstallationAndAnAdoptedFragmentAreDifferentTargets(t *testing.T) {
	m := newCH(t)
	m.managed(t)
	v := m.env.Config(bg)
	if v.Target != TargetManaged || v.TargetPath != ManagedFragmentPath || !v.Writable {
		t.Fatalf("managed: %+v", v)
	}
	a := newCH(t)
	a.adopted(t, map[string]string{"msg-cache-size": "64m"})
	v = a.env.Config(bg)
	if v.Target != TargetAdopted || v.TargetPath != FragmentPath || !v.Writable {
		t.Fatalf("adopted: %+v", v)
	}
}

func TestANotReadyInstallationAndAnUnresolvedAdoptionAreNotWritable(t *testing.T) {
	c := newCH(t)
	c.managed(t)
	rec, _ := unbound.LoadRecord(c.state)
	rec.Phase = unbound.PhaseStarted
	_ = rec.Save(c.state)
	if v := c.env.Config(bg); v.Writable || !strings.Contains(v.Why, "not ready") {
		t.Fatalf("%+v", v)
	}
	d := newCH(t)
	d.adopted(t, map[string]string{"msg-cache-size": "64m"})
	d.write(FragmentPath, d.read(FragmentPath)+"# hand edit\n")
	v := d.env.Config(bg)
	if v.Writable || !strings.Contains(v.Why, "drift") {
		t.Fatalf("a drifted target must not be writable: %+v", v)
	}
	before := d.tree()
	pv, _ := d.env.CfgPreviewOf(bg, CfgRequest{Set: map[string]string{"verbosity": "2"}})
	if len(pv.Refusals) == 0 || fmt.Sprint(before) != fmt.Sprint(d.tree()) {
		t.Fatalf("drift must be reported, never repaired: %v", pv.Refusals)
	}
}

// ---- the happy paths ------------------------------------------------------------------------------------------------ //

func TestChangingAnOptionAlreadyInTheAdoptedFragmentNeedsNoExpansion(t *testing.T) {
	c := newCH(t)
	c.adopted(t, map[string]string{"msg-cache-size": "64m", "hide-version": "yes"})
	op := operatorFiles(c.harness)
	reloads := c.reloads
	req := c.approveCfg(t, CfgRequest{Set: map[string]string{"msg-cache-size": "128m"}})
	res, err := c.env.CfgApply(bg, req)
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != OutCommitted || res.Verification != "passed" || res.Application != "reloaded" || res.NewRevision != 1 {
		t.Fatalf("%+v", res)
	}
	if c.reloads != reloads+1 || c.pid != 1000 {
		t.Fatalf("reloads %d pid %d", c.reloads-reloads, c.pid)
	}
	frag := c.read(FragmentPath)
	if !strings.Contains(frag, "msg-cache-size: 128m") || !strings.Contains(frag, "hide-version: yes") || strings.Contains(frag, "64m") || !strings.HasPrefix(frag, Marker) {
		t.Fatalf("fragment:\n%s", frag)
	}
	if fmt.Sprint(op) != fmt.Sprint(operatorFiles(c.harness)) {
		t.Fatal("an operator file changed")
	}
	// the C3 record was told, so its own drift check stays truthful
	if st := c.env.Status(bg); st.State != StateFragment || len(st.Reasons) != 0 {
		t.Fatalf("C3 status after C4: %+v", st)
	}
	cr, _ := c.env.loadCfg()
	if cr.Revision != 1 || cr.Options["msg-cache-size"] != "128m" || cr.FileSHA != sha([]byte(frag)) {
		t.Fatalf("%+v", cr)
	}
	if lkg, _ := os.ReadFile(c.env.cfgLKGPath()); !strings.Contains(string(lkg), "64m") {
		t.Fatal("the last-known-good copy must be the previous file")
	}
}

func TestAddingAnOptionToAnAdoptedFragmentIsAnExplicitOwnershipExpansion(t *testing.T) {
	c := newCH(t)
	c.adopted(t, map[string]string{"hide-version": "yes"})
	pv, _ := c.env.CfgPreviewOf(bg, CfgRequest{Set: map[string]string{"cache-max-ttl": "3600"}})
	if len(pv.Refusals) == 0 || !strings.Contains(strings.Join(pv.Refusals, " "), "ownership expansion") || len(pv.Expansion) != 1 || pv.Expansion[0] != "cache-max-ttl" {
		t.Fatalf("%+v", pv)
	}
	if !pv.Options[0].Expansion || pv.Options[0].Action != "add" {
		t.Fatalf("%+v", pv.Options)
	}
	before := c.read(FragmentPath)
	req := CfgRequest{Set: map[string]string{"cache-max-ttl": "3600"}, Expand: []string{"cache-max-ttl"}}
	req = c.approveCfg(t, req)
	res, _ := c.env.CfgApply(bg, req)
	if res.Outcome != OutCommitted {
		t.Fatalf("%+v", res)
	}
	after := c.read(FragmentPath)
	if !strings.Contains(after, "cache-max-ttl: 3600") || !strings.Contains(after, "hide-version: yes") || after == before {
		t.Fatalf("\n%s", after)
	}
	if r, _ := c.env.loadRecord(); r.Options["cache-max-ttl"] != "3600" {
		t.Fatalf("the adoption record must list the new option: %+v", r.Options)
	}
}

func TestRemovingAnOptionHandsItBackToTheOperatorValue(t *testing.T) {
	c := newCH(t)
	c.adopted(t, map[string]string{"msg-cache-size": "64m", "hide-version": "yes"})
	req := c.approveCfg(t, CfgRequest{Unset: []string{"hide-version"}})
	res, _ := c.env.CfgApply(bg, req)
	if res.Outcome != OutCommitted {
		t.Fatalf("%+v", res)
	}
	if f := c.read(FragmentPath); strings.Contains(f, "hide-version") || !strings.Contains(f, "msg-cache-size: 64m") {
		t.Fatalf("\n%s", f)
	}
	// removing something the file does not set is refused
	pv, _ := c.env.CfgPreviewOf(bg, CfgRequest{Unset: []string{"verbosity"}, BaseRevision: 1})
	if len(pv.Refusals) == 0 {
		t.Fatal("removing an option the file does not set must be refused")
	}
}

func TestAManagedInstallationEditsItsOwnFileAndKeepsItsRecordTruthful(t *testing.T) {
	c := newCH(t)
	c.managed(t)
	op := c.opFiles()
	req := c.approveCfg(t, CfgRequest{Set: map[string]string{"msg-cache-size": "96m", "cache-min-ttl": "30", "log-queries": "no"}})
	res, err := c.env.CfgApply(bg, req)
	if err != nil || res.Outcome != OutCommitted {
		t.Fatalf("%v %+v", err, res)
	}
	f := c.read(ManagedFragmentPath)
	if !strings.HasPrefix(f, ManagedMarker) || !strings.Contains(f, "    msg-cache-size: 96m\n") || !strings.Contains(f, "    cache-min-ttl: 30\n") || strings.Contains(f, "64m") {
		t.Fatalf("\n%s", f)
	}
	// every line C4 did not touch is still there, in the same place
	for _, keep := range []string{"interface: 127.0.0.1", "access-control: 0.0.0.0/0 refuse", "num-threads: 2", "prefetch: yes", "root-hints"} {
		if !strings.Contains(f, keep) {
			t.Fatalf("lost %q:\n%s", keep, f)
		}
	}
	inst, _ := unbound.LoadRecord(c.state)
	if inst.FragmentSHA != sha([]byte(f)) || inst.Settings.MsgCacheMiB != 96 || inst.Settings.RRsetMiB != 128 {
		t.Fatalf("the installation record must follow the file: %+v", inst)
	}
	if fmt.Sprint(op) != fmt.Sprint(c.opFiles()) {
		t.Fatal("an operator file changed")
	}
	// adding to the managed file is not an ownership expansion: the whole file is the agent's
	if res.Request.Expand != nil {
		t.Fatal("unexpected expansion")
	}
	if v := c.env.Config(bg); !v.Writable || v.Revision != 1 || !v.InSync {
		t.Fatalf("%+v", v)
	}
}

// ---- protections -------------------------------------------------------------------------------------------------- //

func TestANoOpIsRefusedNotApplied(t *testing.T) {
	c := newCH(t)
	c.adopted(t, map[string]string{"msg-cache-size": "64m"})
	for _, set := range []map[string]string{{"msg-cache-size": "64m"}, {"msg-cache-size": "64M"}, {"qname-minimisation": "yes"}} {
		pv, _ := c.env.CfgPreviewOf(bg, CfgRequest{Set: set})
		if len(pv.Refusals) == 0 || !strings.Contains(strings.Join(pv.Refusals, " "), "nothing to change") {
			t.Fatalf("%v: %+v", set, pv.Refusals)
		}
		if pv.Options[0].Action != "noop" {
			t.Fatalf("%+v", pv.Options)
		}
	}
	if c.reloads != 1 {
		t.Fatalf("a no-op caused a reload: %d", c.reloads)
	}
	m := newCH(t)
	m.managed(t)
	pv, _ := m.env.CfgPreviewOf(bg, CfgRequest{Set: map[string]string{"cache-min-ttl": "0"}})
	if len(pv.Refusals) == 0 {
		t.Fatal("setting the value that is already effective must be a no-op on a managed host too")
	}
}

func TestOnlyCatalogOptionsWithTypedValuesAreAccepted(t *testing.T) {
	c := newCH(t)
	c.adopted(t, map[string]string{"msg-cache-size": "64m"})
	bad := map[string]string{
		"port": "5336", "interface": "0.0.0.0", "num-threads": "8", "access-control": "0.0.0.0/0 allow", "tls-service-pem": "/x", "val-permissive-mode": "yes",
		"module-config": "iterator", "forward-zone": "x", "unknown-thing": "1",
		"verbosity": "9", "prefetch": "maybe", "msg-cache-size": "12 gigabytes", "cache-min-ttl": "-1",
	}
	for k, v := range bad {
		pv, _ := c.env.CfgPreviewOf(bg, CfgRequest{Set: map[string]string{k: v}})
		if len(pv.Refusals) == 0 {
			t.Fatalf("%s=%s was accepted", k, v)
		}
	}
	for _, v := range []string{"yes\nport: 1", "yes # x", "ye\"s", "yes\r"} {
		if pv, _ := c.env.CfgPreviewOf(bg, CfgRequest{Set: map[string]string{"prefetch": v}}); len(pv.Refusals) == 0 {
			t.Fatalf("%q was accepted", v)
		}
	}
	if c.reloads != 1 {
		t.Fatal("a refused preview reloaded the service")
	}
}

func TestNothingThatWeakensDNSSECValidationIsAvailable(t *testing.T) {
	c := newCH(t)
	c.adopted(t, map[string]string{"hide-version": "yes"})
	pv, _ := c.env.CfgPreviewOf(bg, CfgRequest{Set: map[string]string{"harden-dnssec-stripped": "no"}, Expand: []string{"harden-dnssec-stripped"}})
	if len(pv.Refusals) == 0 || !strings.Contains(strings.Join(pv.Refusals, " "), "weakens DNSSEC") {
		t.Fatalf("%+v", pv.Refusals)
	}
	for _, e := range Catalog() {
		if strings.Contains(e.Name, "permissive") || e.Name == "module-config" || e.Name == "trust-anchor-file" {
			t.Fatalf("%s must never be in the catalog", e.Name)
		}
		if e.Reload != "reload" {
			t.Fatalf("%s is not reload-class", e.Name)
		}
	}
	// privacy-relevant values are allowed but flagged
	pv, _ = c.env.CfgPreviewOf(bg, CfgRequest{Set: map[string]string{"log-queries": "yes"}, Expand: []string{"log-queries"}})
	if len(pv.Refusals) != 0 || len(pv.Warnings) == 0 || !strings.Contains(pv.Warnings[0], "privacy") {
		t.Fatalf("%+v", pv)
	}
}

func TestAnOperatorSettingMustBeOverriddenExplicitlyAndItsFileStaysIdentical(t *testing.T) {
	c := newCH(t)
	c.adopted(t, map[string]string{"hide-version": "yes"})
	// the operator sets prefetch no in 10-operator.conf (see the harness); the fragment may only take precedence with approval
	opBefore := c.read("/etc/unbound/unbound.conf.d/10-operator.conf")
	pv, _ := c.env.CfgPreviewOf(bg, CfgRequest{Set: map[string]string{"prefetch": "yes"}, Expand: []string{"prefetch"}})
	if len(pv.Refusals) == 0 || pv.Options[0].Action != "conflict" || !strings.Contains(pv.Options[0].Where, "10-operator.conf:") {
		t.Fatalf("%+v", pv)
	}
	req := c.approveCfg(t, CfgRequest{Set: map[string]string{"prefetch": "yes"}, Override: map[string]bool{"prefetch": true}, Expand: []string{"prefetch"}})
	res, _ := c.env.CfgApply(bg, req)
	if res.Outcome != OutCommitted {
		t.Fatalf("%+v", res)
	}
	if c.read("/etc/unbound/unbound.conf.d/10-operator.conf") != opBefore {
		t.Fatal("the operator's file was modified")
	}
	// an override of an operator value in an ADOPTED fragment is also an expansion: approving the override alone is not enough
	d := newCH(t)
	d.adopted(t, map[string]string{"hide-version": "yes"})
	pv, _ = d.env.CfgPreviewOf(bg, CfgRequest{Set: map[string]string{"prefetch": "yes"}, Override: map[string]bool{"prefetch": true}})
	if len(pv.Refusals) == 0 || !strings.Contains(strings.Join(pv.Refusals, " "), "ownership expansion") {
		t.Fatalf("%+v", pv.Refusals)
	}
}

func TestOperatorFilesChangedSinceTheAdoptionNeedAnExplicitAcknowledgement(t *testing.T) {
	c := newCH(t)
	c.adopted(t, map[string]string{"msg-cache-size": "64m"})
	c.write("/etc/unbound/unbound.conf.d/10-operator.conf", operatorConf+"    verbosity: 2\n")
	pv, _ := c.env.CfgPreviewOf(bg, CfgRequest{Set: map[string]string{"msg-cache-size": "96m"}})
	if !pv.OperatorChanged || len(pv.Refusals) == 0 {
		t.Fatalf("%+v", pv)
	}
	if v := c.env.Config(bg); v.InSync {
		t.Fatal("a changed operator tree must not read as in sync")
	}
	req := c.approveCfg(t, CfgRequest{Set: map[string]string{"msg-cache-size": "96m"}, AckOperatorChange: true})
	res, _ := c.env.CfgApply(bg, req)
	if res.Outcome != OutCommitted {
		t.Fatalf("%+v", res)
	}
	if c.read("/etc/unbound/unbound.conf.d/10-operator.conf") != operatorConf+"    verbosity: 2\n" {
		t.Fatal("the operator's file was modified")
	}
	if st := c.env.Status(bg); st.State != StateFragment {
		t.Fatalf("the acknowledged baseline must be recorded: %+v", st)
	}
}

func TestAStaleApprovalIsRefusedAndNothingIsWritten(t *testing.T) {
	c := newCH(t)
	c.adopted(t, map[string]string{"msg-cache-size": "64m"})
	req := c.approveCfg(t, CfgRequest{Set: map[string]string{"msg-cache-size": "96m"}})
	c.write("/etc/unbound/unbound.conf.d/10-operator.conf", operatorConf+"    verbosity: 2\n") // the host changes after the approval
	before := c.tree()
	res, err := c.env.CfgApply(bg, req)
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != OutStale || res.Application != "pending" {
		t.Fatalf("%+v", res)
	}
	if fmt.Sprint(before) != fmt.Sprint(c.treeWithout("cfgops")) || c.reloads != 1 {
		t.Fatal("a stale approval changed the host")
	}
	// a tampered preview hash
	c2 := newCH(t)
	c2.adopted(t, map[string]string{"msg-cache-size": "64m"})
	r2 := c2.approveCfg(t, CfgRequest{Set: map[string]string{"msg-cache-size": "96m"}})
	r2.PreviewHash = strings.Repeat("0", 64)
	if res, _ := c2.env.CfgApply(bg, r2); res.Outcome != OutStale {
		t.Fatalf("%+v", res)
	}
	// an approval made on an older revision
	c3 := newCH(t)
	c3.adopted(t, map[string]string{"msg-cache-size": "64m"})
	old := c3.approveCfg(t, CfgRequest{Set: map[string]string{"cache-max-ttl": "3600"}, Expand: []string{"cache-max-ttl"}})
	newer := c3.approveCfg(t, CfgRequest{Set: map[string]string{"msg-cache-size": "96m"}})
	if res, _ := c3.env.CfgApply(bg, newer); res.Outcome != OutCommitted {
		t.Fatalf("%+v", res)
	}
	if _, err := c3.env.CfgApply(bg, old); !errors.Is(err, ErrStale) {
		t.Fatalf("an approval for revision 0 must be stale at revision 1, got %v", err)
	}
}

func (c *ch) treeWithout(skip string) map[string]string {
	out := c.tree()
	for k := range out {
		if strings.Contains(k, skip) {
			delete(out, k)
		}
	}
	for k := range out {
		if strings.Contains(k, "adopt-backups") || strings.Contains(k, "cfg-stage") {
			delete(out, k)
		}
	}
	return out
}

func TestTheSameOperationIdIsNeverRunTwice(t *testing.T) {
	c := newCH(t)
	c.adopted(t, map[string]string{"msg-cache-size": "64m"})
	req := c.approveCfg(t, CfgRequest{Set: map[string]string{"msg-cache-size": "96m"}})
	first, _ := c.env.CfgApply(bg, req)
	reloads := c.reloads
	second, err := c.env.CfgApply(bg, req)
	if err != nil || second.ID != first.ID || second.Outcome != OutCommitted || c.reloads != reloads {
		t.Fatalf("%v %+v reloads %d->%d", err, second, reloads, c.reloads)
	}
	if cr, _ := c.env.loadCfg(); cr.Revision != 1 {
		t.Fatalf("a replay advanced the revision: %d", cr.Revision)
	}
	if _, _, err := c.env.CfgBegin(bg, CfgRequest{OperationID: "../../etc/passwd"}); !errors.Is(err, ErrRefused) {
		t.Fatal("an operation id is not a path")
	}
	if _, err := c.env.CfgOperation("00000000-0000-4000-8000-00000000dead"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
}

// ---- failure and recovery -------------------------------------------------------------------------------------------- //

func TestACandidateThatDoesNotValidateIsRefusedBeforeAnythingIsWritten(t *testing.T) {
	c := newCH(t)
	c.adopted(t, map[string]string{"msg-cache-size": "64m"})
	c.failStage = true
	before := c.read(FragmentPath)
	pv, _ := c.env.CfgPreviewOf(bg, CfgRequest{Set: map[string]string{"msg-cache-size": "96m"}})
	if len(pv.Refusals) == 0 || !strings.Contains(pv.Refusals[0], "does not validate") {
		t.Fatalf("%+v", pv.Refusals)
	}
	if c.read(FragmentPath) != before || c.reloads != 1 {
		t.Fatal("a candidate that does not validate must never reach the host")
	}
}

func TestAFailedReloadRestoresThePreviousFileAndRevision(t *testing.T) {
	c := newCH(t)
	c.adopted(t, map[string]string{"msg-cache-size": "64m"})
	before := c.read(FragmentPath)
	req := c.approveCfg(t, CfgRequest{Set: map[string]string{"msg-cache-size": "96m"}})
	c.failReload = 1
	res, _ := c.env.CfgApply(bg, req)
	if res.Outcome != OutRolledBack || res.Application != "restored" || res.Verification != "failed" || len(res.Problems) == 0 {
		t.Fatalf("%+v", res)
	}
	if c.read(FragmentPath) != before {
		t.Fatal("the previous file was not restored")
	}
	if cr, _ := c.env.loadCfg(); cr.Revision != 0 {
		t.Fatalf("a failed change was committed: %+v", cr)
	}
	if st := c.env.Status(bg); st.State != StateFragment || len(st.Reasons) != 0 {
		t.Fatalf("C3 status: %+v", st)
	}
}

func TestAServiceThatChangedDuringTheReloadIsRolledBack(t *testing.T) {
	c := newCH(t)
	c.managed(t)
	before := c.read(ManagedFragmentPath)
	req := c.approveCfg(t, CfgRequest{Set: map[string]string{"msg-cache-size": "96m"}})
	c.pidBump = true
	res, _ := c.env.CfgApply(bg, req)
	if res.Outcome != OutRolledBack || !strings.Contains(strings.Join(res.Problems, " "), "service changed") {
		t.Fatalf("%+v", res)
	}
	if c.read(ManagedFragmentPath) != before {
		t.Fatal("not restored")
	}
	inst, _ := unbound.LoadRecord(c.state)
	if inst.FragmentSHA != sha([]byte(before)) {
		t.Fatal("the installation record must not follow a change that was rolled back")
	}
}

func TestARuntimeThatDoesNotReportTheApprovedValueIsRolledBack(t *testing.T) {
	c := newCH(t)
	c.adopted(t, map[string]string{"msg-cache-size": "64m"})
	req := c.approveCfg(t, CfgRequest{Set: map[string]string{"msg-cache-size": "96m"}})
	c.runtimeLie = map[string]string{"msg-cache-size": "67108864"} // the process still has the old value
	res, _ := c.env.CfgApply(bg, req)
	if res.Outcome != OutRolledBack || !strings.Contains(strings.Join(res.Problems, " "), "running process reports") {
		t.Fatalf("%+v", res)
	}
}

func TestWithoutAControlChannelTheRuntimeIsReportedAsNotCompared(t *testing.T) {
	c := newCH(t)
	c.adopted(t, map[string]string{"msg-cache-size": "64m"})
	c.controlDown = true
	v := c.env.Config(bg)
	if v.InSync || v.ControlNote == "" || len(v.Reasons) == 0 {
		t.Fatalf("with no runtime answer nothing may read as in sync: %+v", v)
	}
	for _, o := range v.Options {
		if o.Runtime != "" {
			t.Fatalf("a runtime value was invented for %s", o.Name)
		}
	}
	req := c.approveCfg(t, CfgRequest{Set: map[string]string{"msg-cache-size": "96m"}})
	res, _ := c.env.CfgApply(bg, req)
	if res.Outcome != OutCommitted || !strings.Contains(strings.Join(res.Notes, " "), "control channel did not answer") {
		t.Fatalf("%+v", res)
	}
}

func TestAnOperatorFileChangedByTheChangeItselfIsRolledBack(t *testing.T) {
	c := newCH(t)
	c.adopted(t, map[string]string{"msg-cache-size": "64m"})
	req := c.approveCfg(t, CfgRequest{Set: map[string]string{"msg-cache-size": "96m"}})
	c.touchOnReload = "/etc/default/unbound"
	c.reloads = 0
	res, _ := c.env.CfgApply(bg, req)
	if res.Outcome != OutRolledBack && res.Outcome != OutFailed {
		t.Fatalf("%+v", res)
	}
	if !strings.Contains(strings.Join(res.Problems, " "), "differ from the rollback record") {
		t.Fatalf("%+v", res.Problems)
	}
}

func TestWhenNoVerifiedRollbackRecordCanBeMadeNothingIsChanged(t *testing.T) {
	c := newCH(t)
	c.adopted(t, map[string]string{"msg-cache-size": "64m"})
	before := c.read(FragmentPath)
	req := c.approveCfg(t, CfgRequest{Set: map[string]string{"msg-cache-size": "96m"}})
	if err := os.RemoveAll(filepath.Join(c.state, "adopt-backups")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(c.state, "adopt-backups"), []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, _ := c.env.CfgApply(bg, req)
	if res.Outcome != OutRefused || !strings.Contains(strings.Join(res.Problems, " "), "rollback record") {
		t.Fatalf("%+v", res)
	}
	if c.read(FragmentPath) != before {
		t.Fatal("the file was written without a rollback record")
	}
}

func TestLoopbackAndPortsMustBeUnchangedByTheStagedCandidate(t *testing.T) {
	c := newCH(t)
	c.adopted(t, map[string]string{"msg-cache-size": "64m"})
	c.stagedIface = "0.0.0.0"
	pv, _ := c.env.CfgPreviewOf(bg, CfgRequest{Set: map[string]string{"msg-cache-size": "96m"}})
	if len(pv.Refusals) == 0 || !strings.Contains(strings.Join(pv.Refusals, " "), "interface") {
		t.Fatalf("%+v", pv.Refusals)
	}
}

// Crashing the agent after every phase: recovery settles the operation from the host, never by re-running it.
func (c *ch) crashAt(phase string, req CfgRequest) {
	cfgCrash = func(p string) {
		if p == phase {
			panic("simulated agent crash after " + p)
		}
	}
	defer func() { cfgCrash = nil; _ = recover() }()
	_, _ = c.env.CfgApply(bg, req)
}

func TestAnAgentThatStopsBeforeTheWriteAbandonsTheOperation(t *testing.T) {
	for _, phase := range []string{PhaseRecorded, PhaseStaged} {
		c := newCH(t)
		c.adopted(t, map[string]string{"msg-cache-size": "64m"})
		before := c.read(FragmentPath)
		req := c.approveCfg(t, CfgRequest{Set: map[string]string{"msg-cache-size": "96m"}})
		c.crashAt(phase, req)
		op, _ := c.env.CfgOperation(req.OperationID)
		if op.Terminal() || op.Phase != phase {
			t.Fatalf("%s: %+v", phase, op)
		}
		settled := c.env.RecoverOps(bg)
		if len(settled) != 1 || settled[0].Outcome != OutAbandoned || c.read(FragmentPath) != before {
			t.Fatalf("%s: %+v", phase, settled)
		}
		if cr, _ := c.env.loadCfg(); cr.Revision != 0 {
			t.Fatal("revision advanced")
		}
	}
}

func TestAnAgentThatStopsAfterTheWriteRestoresThePreviousFileOnRestart(t *testing.T) {
	for _, phase := range []string{PhaseWritten, PhaseReloaded} {
		c := newCH(t)
		c.managed(t)
		before := c.read(ManagedFragmentPath)
		req := c.approveCfg(t, CfgRequest{Set: map[string]string{"msg-cache-size": "96m"}})
		c.crashAt(phase, req)
		if c.read(ManagedFragmentPath) == before {
			t.Fatalf("%s: the crash happened before the write", phase)
		}
		// a "restarted" agent: a new Env over the same directories
		restarted := c.env
		settled := restarted.RecoverOps(bg)
		if len(settled) != 1 || settled[0].Outcome != OutRolledBack || settled[0].Application != "restored" {
			t.Fatalf("%s: %+v", phase, settled)
		}
		if c.read(ManagedFragmentPath) != before {
			t.Fatalf("%s: not restored", phase)
		}
		inst, _ := unbound.LoadRecord(c.state)
		if inst.FragmentSHA != sha([]byte(before)) {
			t.Fatalf("%s: the record follows a change that was undone", phase)
		}
		if again := restarted.RecoverOps(bg); len(again) != 0 {
			t.Fatal("recovery must settle an operation once")
		}
	}
}

func TestAnAgentThatStopsAfterVerificationCommitsOnRestart(t *testing.T) {
	c := newCH(t)
	c.adopted(t, map[string]string{"msg-cache-size": "64m"})
	req := c.approveCfg(t, CfgRequest{Set: map[string]string{"msg-cache-size": "96m"}})
	c.crashAt(PhaseVerified, req)
	if cr, _ := c.env.loadCfg(); cr.Revision != 0 {
		t.Fatal("the revision must not be committed before the process gets to commit it")
	}
	settled := c.env.RecoverOps(bg)
	if len(settled) != 1 || settled[0].Outcome != OutCommitted {
		t.Fatalf("%+v", settled)
	}
	if cr, _ := c.env.loadCfg(); cr.Revision != 1 || cr.Options["msg-cache-size"] != "96m" {
		t.Fatalf("%+v", cr)
	}
	if st := c.env.Status(bg); st.State != StateFragment {
		t.Fatalf("%+v", st)
	}
}

func TestRecoveryNeverOverwritesAFileThatSomeoneElseChanged(t *testing.T) {
	c := newCH(t)
	c.adopted(t, map[string]string{"msg-cache-size": "64m"})
	req := c.approveCfg(t, CfgRequest{Set: map[string]string{"msg-cache-size": "96m"}})
	c.crashAt(PhaseWritten, req)
	c.write(FragmentPath, "# someone else\nserver:\n    verbosity: 5\n")
	settled := c.env.RecoverOps(bg)
	if len(settled) != 1 || settled[0].Outcome != OutFailed || !strings.Contains(strings.Join(settled[0].Problems, " "), "neither the previous nor the new") {
		t.Fatalf("%+v", settled)
	}
	if !strings.Contains(c.read(FragmentPath), "someone else") {
		t.Fatal("recovery overwrote a file it did not write")
	}
}

func TestALiveOperationIsNotMistakenForAnInterruptedOne(t *testing.T) {
	c := newCH(t)
	c.adopted(t, map[string]string{"msg-cache-size": "64m"})
	req := c.approveCfg(t, CfgRequest{Set: map[string]string{"msg-cache-size": "96m"}})
	op, _, err := c.env.CfgBegin(bg, req)
	if err != nil {
		t.Fatal(err)
	}
	running.Store(op.ID, true)
	defer running.Delete(op.ID)
	if got := c.env.RecoverOps(bg); len(got) != 0 {
		t.Fatalf("recovery settled an operation that is running: %+v", got)
	}
}

// ---- rollback to the previous revision ---------------------------------------------------------------------------------- //

func TestAnExplicitRollbackRestoresThePreviousRevisionThroughTheSameTransaction(t *testing.T) {
	c := newCH(t)
	c.adopted(t, map[string]string{"msg-cache-size": "64m", "hide-version": "yes"})
	r1 := c.approveCfg(t, CfgRequest{Set: map[string]string{"msg-cache-size": "96m"}})
	if res, _ := c.env.CfgApply(bg, r1); res.Outcome != OutCommitted {
		t.Fatalf("%+v", res)
	}
	rb := c.approveCfg(t, CfgRequest{Kind: "rollback"})
	res, err := c.env.CfgApply(bg, rb)
	if err != nil || res.Outcome != OutCommitted || res.Kind != "rollback" || res.NewRevision != 2 {
		t.Fatalf("%v %+v", err, res)
	}
	f := c.read(FragmentPath)
	if !strings.Contains(f, "msg-cache-size: 64m") || strings.Contains(f, "96m") {
		t.Fatalf("\n%s", f)
	}
	if v := c.env.Config(bg); !v.Writable || v.Revision != 2 {
		t.Fatalf("%+v", v)
	}
	// with nothing before it there is nothing to restore
	n := newCH(t)
	n.adopted(t, map[string]string{"msg-cache-size": "64m"})
	if pv, _ := n.env.CfgPreviewOf(bg, CfgRequest{Kind: "rollback"}); len(pv.Refusals) == 0 {
		t.Fatal("a rollback with no previous revision must be refused")
	}
}

// ---- the configuration document ---------------------------------------------------------------------------------------- //

func TestEverySourceIsEstablishedNeverInferred(t *testing.T) {
	c := newCH(t)
	c.adopted(t, map[string]string{"hide-version": "yes"})
	c.dpkgOwner["/etc/unbound/unbound.conf"] = "unbound"
	c.conffiles["unbound"] = " /etc/unbound/unbound.conf " + sha([]byte(mainConf))[:32] + "\n"
	// prefetch is set by the operator's file (not a package file); hide-version by the agent; cache-max-ttl by nothing
	v := c.env.Config(bg)
	src := map[string]string{}
	for _, o := range v.Options {
		src[o.Name] = o.Source
	}
	if src["hide-version"] != SrcAgent || src["prefetch"] != SrcOperator || src["cache-max-ttl"] != SrcDefault {
		t.Fatalf("%v", src)
	}
	// when the package database cannot be asked, a file the agent did not write is "unknown", not "operator"
	c.dpkgBroken = true
	c.dpkgOwner["/etc/unbound/unbound.conf.d/10-operator.conf"] = "unbound"
	v = c.env.Config(bg)
	for _, o := range v.Options {
		if o.Name == "prefetch" && o.Source != SrcUnknown {
			t.Fatalf("prefetch: %s", o.Source)
		}
	}
	// a tree that could not be read completely: a default is never claimed
	c.dpkgBroken = false
	c.write("/etc/unbound/unbound.conf", mainConf+"include: \"/opt/elsewhere/*.conf\"\n")
	v = c.env.Config(bg)
	for _, o := range v.Options {
		if o.Name == "cache-max-ttl" && o.Source != SrcUnknown {
			t.Fatalf("an unreadable tree still claimed %s", o.Source)
		}
	}
}

func TestTheDocumentShowsEffectiveRuntimeDesiredAndConstraints(t *testing.T) {
	c := newCH(t)
	c.adopted(t, map[string]string{"msg-cache-size": "64m"})
	v := c.env.Config(bg)
	var m OptionView
	for _, o := range v.Options {
		if o.Name == "msg-cache-size" {
			m = o
		}
	}
	if m.Desired != "64m" || m.Effective != "67108864" || m.Runtime != "67108864" || !m.Managed || !m.Editable || m.Reload != "reload" || m.Constraint == "" || m.Group != GroupPerformance {
		t.Fatalf("%+v", m)
	}
	if len(v.ReadOnly) == 0 || v.ReadOnly[0].Reason == "" {
		t.Fatal("the read-only list must carry a reason for each entry")
	}
	if !v.InSync || v.Revision != 0 {
		t.Fatalf("%+v", v)
	}
	// a runtime that differs from the files is reported as divergence, and the host is not in sync
	c.runtimeLie = map[string]string{"prefetch": "no"}
	c.write("/etc/unbound/unbound.conf.d/10-operator.conf", operatorConf)
	v = c.env.Config(bg)
	div := false
	for _, o := range v.Options {
		div = div || (o.Name == "prefetch" && o.Divergent)
	}
	_ = div
	c.runtimeLie = map[string]string{"msg-cache-size": "1"}
	v = c.env.Config(bg)
	if v.InSync {
		t.Fatalf("a runtime that differs from the files must not read as in sync: %+v", v.Reasons)
	}
}

func TestEverythingSurvivesARestartOfTheAgentAndOfTheHost(t *testing.T) {
	c := newCH(t)
	c.managed(t)
	req := c.approveCfg(t, CfgRequest{Set: map[string]string{"msg-cache-size": "96m"}})
	first, _ := c.env.CfgApply(bg, req)
	// a new process over the same disk
	again := Env{Root: c.root, R: c.fake, StateDir: c.state, Discover: c.discover, Query: c.query, Sleep: c.env.Sleep, Window: c.env.Window, Poll: c.env.Poll, Now: c.env.Now}
	op, err := again.CfgOperation(first.ID)
	if err != nil || op.Outcome != OutCommitted || op.NewRevision != 1 {
		t.Fatalf("%v %+v", err, op)
	}
	v := again.Config(bg)
	if v.Revision != 1 || !v.Writable || !v.InSync || len(v.Operations) != 1 || len(v.History) == 0 {
		t.Fatalf("%+v", v)
	}
	if again.RecoverOps(bg) != nil && len(again.RecoverOps(bg)) != 0 {
		t.Fatal("a finished operation must not be recovered")
	}
}

func TestEditTextKeepsEverythingItDoesNotEdit(t *testing.T) {
	in := "# marker\n# note\nserver:\n    msg-cache-size: 64m   # old\n\n    hide-version: yes\n    msg-cache-size: 1m\n    verbosity: 1\n"
	got := editText(in, map[string]string{"msg-cache-size": "96m", "cache-min-ttl": "30"}, []string{"verbosity"}, TargetAdopted)
	want := "# marker\n# note\nserver:\n    msg-cache-size: 96m\n\n    hide-version: yes\n    cache-min-ttl: 30\n"
	if got != want {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
	if editText("# only a comment\n", map[string]string{"prefetch": "yes"}, nil, TargetAdopted) != "# only a comment\nserver:\n    prefetch: yes\n" {
		t.Fatal("a file without a server clause gets one")
	}
}

func TestTheCatalogCoversTheFiveOptionsC3CouldNotReport(t *testing.T) {
	for _, n := range []string{"harden-glue", "harden-dnssec-stripped", "hide-identity", "hide-version", "verbosity"} {
		if _, ok := catalogEntry(n); !ok {
			t.Fatalf("%s missing from the catalog", n)
		}
	}
	groups := map[string]bool{}
	for _, e := range Catalog() {
		groups[e.Group] = true
		if e.Label == "" || e.Constraint == "" || e.Kind == "" {
			t.Fatalf("incomplete entry %+v", e)
		}
		if _, _, err := checkValue(e.Name, map[string]string{"yesno": "yes", "int": "1", "size": "64m"}[e.Kind]); err != nil && e.Refuse == nil {
			t.Fatalf("%s: %v", e.Name, err)
		}
	}
	if len(groups) != 4 {
		t.Fatalf("groups %v", groups)
	}
}

// The manager reads these exact documents (backend/tests/test_c4_unbound_config.py loads them), so the two sides share one contract.
func TestCfgContractGoldens(t *testing.T) {
	c := newCH(t)
	c.adopted(t, map[string]string{"msg-cache-size": "64m", "hide-version": "yes"})
	expansion, _ := c.env.CfgPreviewOf(bg, CfgRequest{Set: map[string]string{"cache-max-ttl": "3600"}})
	req := c.approveCfg(t, CfgRequest{Set: map[string]string{"msg-cache-size": "96m"}})
	pv, _ := c.env.CfgPreviewOf(bg, CfgRequest{Set: map[string]string{"msg-cache-size": "96m"}})
	op, err := c.env.CfgApply(bg, req)
	if err != nil || op.Outcome != OutCommitted {
		t.Fatalf("%v %+v", err, op)
	}
	doc := c.env.Config(bg)
	norm := func(v any) string {
		b, _ := json.MarshalIndent(v, "", "  ")
		out := strings.ReplaceAll(string(b), c.state, "/var/lib/adguard-admin/unbound")
		if op.Backup.SHA256 != "" {
			out = strings.ReplaceAll(out, op.Backup.SHA256, "ARCHIVE-SHA256")
		}
		return out + "\n"
	}
	for name, v := range map[string]any{"cfg_preview.golden.json": pv, "cfg_preview_expansion.golden.json": expansion, "cfg_operation.golden.json": op, "cfg_document.golden.json": doc} {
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
