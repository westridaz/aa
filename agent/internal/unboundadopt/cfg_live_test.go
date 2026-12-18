//go:build unboundlive

// R6.3 C4 live test: the REAL configuration lifecycle on a REAL Unbound under REAL systemd, as root, on a DISPOSABLE host. It proves what
// the scripted tests cannot: that every option in the catalog really is reload-class (the main PID and the service start time do not move),
// that the running process reports the new value, that the operator's files stay byte-identical, and that an explicit rollback restores the
// previous revision. The managed (C2) target is exercised end to end by the manager harness, which installs it with the real installer.
//
//	go test -c -tags unboundlive -o adopt.test ./internal/unboundadopt && sudo ./adopt.test -test.v -test.run TestLiveConfig
package unboundadopt

import (
	"os"

	"adguard-admin/agent/internal/roles/unbound"
	"context"
	"fmt"
	"strings"
	"testing"
)

type liveChange struct{ name, value string }

// liveChanges: one value per catalog option that differs from what the operator host has, so every change is a real change.
var liveChanges = []liveChange{
	{"msg-cache-size", "8m"}, {"rrset-cache-size", "16m"}, {"prefetch", "yes"}, {"prefetch-key", "yes"},
	{"cache-min-ttl", "60"}, {"cache-max-ttl", "7200"}, {"serve-expired", "yes"},
	{"qname-minimisation", "no"}, {"harden-below-nxdomain", "yes"},
	{"harden-glue", "no"}, {"hide-identity", "no"}, {"hide-version", "yes"},
	{"verbosity", "2"}, {"log-queries", "yes"}, {"log-replies", "yes"}, {"log-servfail", "yes"},
}

func cfgApproved(t *testing.T, e Env, req CfgRequest, n int) CfgRequest {
	t.Helper()
	pv, err := e.CfgPreviewOf(context.Background(), req)
	if err != nil || len(pv.Refusals) > 0 {
		t.Fatalf("preview %v: %v %v", req.Set, err, pv.Refusals)
	}
	req.ObservedHash, req.PreviewHash, req.ApprovedBy, req.BaseRevision = pv.ObservedHash, pv.PreviewHash, "live-test", pv.BaseRevision
	req.OperationID = fmt.Sprintf("%08x-c4c4-4000-8000-0000000000%02x", n, n)
	return req
}

func TestLiveConfigEveryCatalogOptionIsReloadClassOnARealUnbound(t *testing.T) {
	operatorHost(t)
	e := liveEnv(t, t.TempDir())
	ctx := context.Background()
	ad := approve(t, e, Request{Level: LevelFragment, Options: map[string]string{"msg-cache-size": "64m"}})
	if res, err := e.Apply(ctx, ad); err != nil || res.State != StateFragment {
		t.Fatalf("adoption: %v %+v", err, res)
	}
	control := sh(t, `unbound-control status >/dev/null 2>&1 && echo yes || echo no`) == "yes"
	t.Logf("unbound-control available: %v", control)
	base := snapshot(t)
	if c := e.Config(ctx); !c.Writable || c.Target != TargetAdopted {
		t.Fatalf("not writable: %+v", c)
	}
	for i, ch := range liveChanges {
		if ch.value == "yes" || ch.value == "no" { // the default of an option differs between Unbound versions: always ask for the other value
			if cur := strings.TrimSpace(sh(t, "unbound-checkconf -o "+ch.name+" 2>/dev/null || true")); cur == ch.value {
				ch.value = map[string]string{"yes": "no", "no": "yes"}[ch.value]
			}
		}
		req := CfgRequest{Set: map[string]string{ch.name: ch.value}, Expand: []string{ch.name}}
		if _, operatorSets := map[string]bool{"prefetch": true, "hide-identity": true, "verbosity": true}[ch.name]; operatorSets {
			req.Override = map[string]bool{ch.name: true}
		}
		if ch.name == "msg-cache-size" {
			req.Expand = nil // already in the adopted fragment: a change, not an expansion
		}
		req = cfgApproved(t, e, req, i+1)
		before := sh(t, `systemctl show unbound -p MainPID -p ActiveEnterTimestamp | tr '\n' ' '`)
		res, err := e.CfgApply(ctx, req)
		after := sh(t, `systemctl show unbound -p MainPID -p ActiveEnterTimestamp | tr '\n' ' '`)
		if err != nil || res.Outcome != OutCommitted || res.Verification != "passed" {
			t.Fatalf("%s=%s: %v %+v", ch.name, ch.value, err, res)
		}
		if before != after {
			t.Fatalf("%s=%s is not reload-class: the service moved:\n%s\n%s", ch.name, ch.value, before, after)
		}
		runtime := "(no control channel)"
		if control {
			runtime = sh(t, "unbound-control get_option "+ch.name)
			if !sameValue(ch.name, runtime, ch.value) {
				t.Fatalf("%s: the running process reports %q, wanted %s", ch.name, runtime, ch.value)
			}
		}
		t.Logf("%-24s -> %-6s revision %d, PID and start time unchanged, running process reports %s", ch.name, ch.value, res.NewRevision, runtime)
	}
	if s := snapshot(t); s.tree != base.tree || s.certSerial != base.certSerial {
		t.Fatalf("an operator file or the certificate changed:\n%+v\n%+v", base, s)
	}
	// the privacy-relevant values were flagged, and nothing the catalog accepts weakens DNSSEC
	if pv, _ := e.CfgPreviewOf(ctx, CfgRequest{Set: map[string]string{"harden-dnssec-stripped": "no"}, Expand: []string{"harden-dnssec-stripped"}}); len(pv.Refusals) == 0 {
		t.Fatal("harden-dnssec-stripped: no was accepted")
	}
	// an explicit rollback goes back one revision through the same transaction
	rb := cfgApproved(t, e, CfgRequest{Kind: "rollback"}, 0x80)
	res, err := e.CfgApply(ctx, rb)
	if err != nil || res.Outcome != OutCommitted || res.Kind != "rollback" {
		t.Fatalf("rollback: %v %+v", err, res)
	}
	frag := sh(t, "cat "+FragmentPath)
	if strings.Contains(frag, "log-servfail") {
		t.Fatalf("the last change is still in the fragment:\n%s", frag)
	}
	if after := sh(t, `systemctl show unbound -p MainPID -p ActiveEnterTimestamp | tr '\n' ' '`); !strings.Contains(after, "MainPID=") {
		t.Fatalf("%s", after)
	}
	if st := e.Status(ctx); st.State != StateFragment || len(st.Reasons) != 0 {
		t.Fatalf("C3 status after C4: %+v", st)
	}
	t.Logf("final fragment:\n%s", frag)
}

// ---- R6.3 C4 corrective: a failed operation leaves the previous VERIFIED configuration intact, on a real daemon ------------------------ //

type cfgFacts struct{ fragSHA, tree, service, runtimeMaxTTL, status string }

func cfgSnapshot(t *testing.T, e Env) cfgFacts {
	t.Helper()
	f := cfgFacts{
		fragSHA: sh(t, "sha256sum "+FragmentPath+" | cut -d' ' -f1"),
		tree:    sh(t, `cd /etc/unbound && find . -type f ! -name zz-adguard-admin-adopted.conf | sort | xargs sha256sum | sha256sum`),
		service: sh(t, `systemctl show unbound -p MainPID -p ActiveEnterTimestamp | tr '\n' ' '`),
	}
	if sh(t, `unbound-control status >/dev/null 2>&1 && echo yes || echo no`) == "yes" {
		f.runtimeMaxTTL = sh(t, "unbound-control get_option cache-max-ttl")
	}
	c := e.Config(context.Background())
	f.status = fmt.Sprintf("rev=%d in_sync=%v reasons=%v", c.Revision, c.InSync, c.Reasons)
	return f
}

// TestLiveConfigFailedVerificationRestoresThePreviousVerifiedConfiguration: the file is really written, Unbound is really reloaded, and then
// the DNS check is made to fail (the single INJECTED fact: the answers the agent reads after the reload). The agent must restore the exact
// previous file, reload again, leave the revision where it was, never restart the service, and report rolled_back with verification failed.
func TestLiveConfigFailedVerificationRestoresThePreviousVerifiedConfiguration(t *testing.T) {
	operatorHost(t)
	e := liveEnv(t, t.TempDir())
	ctx := context.Background()
	if res, err := e.Apply(ctx, approve(t, e, Request{Level: LevelFragment, Options: map[string]string{"msg-cache-size": "64m"}})); err != nil || res.State != StateFragment {
		t.Fatalf("adoption: %v %+v", err, res)
	}
	good := cfgSnapshot(t, e)
	req := cfgApproved(t, e, CfgRequest{Set: map[string]string{"cache-max-ttl": "3600"}, Expand: []string{"cache-max-ttl"}}, 0x31)
	real := e.query()
	e.Query = func(ctx context.Context, network, addr, name string, cd bool) (unbound.Reply, error) {
		r, err := real(ctx, network, addr, name, cd)
		if b, rerr := os.ReadFile(FragmentPath); rerr == nil && strings.Contains(string(b), "cache-max-ttl") {
			return unbound.Reply{RCode: 5}, err // INJECTED: a daemon that answers differently once the new file is in force
		}
		return r, err
	}
	res, err := e.CfgApply(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("outcome %s, application %s, verification %s, problems %v", res.Outcome, res.Application, res.Verification, res.Problems)
	if res.Outcome == OutCommitted {
		t.Fatal("inconclusive: no probe answered before the change on this host, so the injected difference could not be detected")
	}
	if res.Outcome != OutRolledBack || res.Verification != "failed" || len(res.Problems) == 0 {
		t.Fatalf("a failed verification must be rolled_back with verification failed: %+v", res)
	}
	e.Query = nil
	after := cfgSnapshot(t, e)
	if after != good {
		t.Fatalf("the previous verified configuration is not intact:\nbefore %+v\nafter  %+v", good, after)
	}
	// the very same change, once the daemon behaves, is a normal committed revision
	req2 := cfgApproved(t, e, CfgRequest{Set: map[string]string{"cache-max-ttl": "3600"}, Expand: []string{"cache-max-ttl"}}, 0x32)
	if res2, err := e.CfgApply(ctx, req2); err != nil || res2.Outcome != OutCommitted {
		t.Fatalf("the honest retry: %v %+v", err, res2)
	}
}

// TestLiveConfigAValueUnboundRejectsLeavesEverythingUntouched: a combination the real unbound-checkconf rejects (a minimum lifetime above the
// maximum). It must be stopped by the preview or by the staged validation, before the live file is touched; the host must be exactly as before.
func TestLiveConfigAValueUnboundRejectsLeavesEverythingUntouched(t *testing.T) {
	operatorHost(t)
	e := liveEnv(t, t.TempDir())
	ctx := context.Background()
	if res, err := e.Apply(ctx, approve(t, e, Request{Level: LevelFragment, Options: map[string]string{"msg-cache-size": "64m"}})); err != nil || res.State != StateFragment {
		t.Fatalf("adoption: %v %+v", err, res)
	}
	good := cfgSnapshot(t, e)
	req := CfgRequest{Set: map[string]string{"cache-min-ttl": "999999"}, Expand: []string{"cache-min-ttl"}}
	pv, err := e.CfgPreviewOf(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if len(pv.Refusals) == 0 {
		req.ObservedHash, req.PreviewHash, req.ApprovedBy, req.BaseRevision, req.OperationID = pv.ObservedHash, pv.PreviewHash, "live-test", pv.BaseRevision, "00000041-c4c4-4000-8000-000000000041"
		res, err := e.CfgApply(ctx, req)
		t.Logf("not refused by the preview; apply: %v outcome %s problems %v", err, res.Outcome, res.Problems)
		if err == nil && res.Outcome == OutCommitted {
			t.Fatalf("a value real Unbound rejects was committed: %+v", res)
		}
	}
	if after := cfgSnapshot(t, e); after != good {
		t.Fatalf("a rejected value changed the host:\nbefore %+v\nafter  %+v", good, after)
	}
}
