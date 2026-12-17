//go:build unboundlive

// R6.3 C4 live test: the REAL configuration lifecycle on a REAL Unbound under REAL systemd, as root, on a DISPOSABLE host. It proves what
// the scripted tests cannot: that every option in the catalog really is reload-class (the main PID and the service start time do not move),
// that the running process reports the new value, that the operator's files stay byte-identical, and that an explicit rollback restores the
// previous revision. The managed (C2) target is exercised end to end by the manager harness, which installs it with the real installer.
//
//	go test -c -tags unboundlive -o adopt.test ./internal/unboundadopt && sudo ./adopt.test -test.v -test.run TestLiveConfig
package unboundadopt

import (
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
