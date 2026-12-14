package keepalived

// R6.3: an operator authorization (not the build) is what opens an encrypted kind. These
// tests prove the agent's decision logic; they do not prove any live behaviour.

import (
	"strings"
	"testing"
	"time"

	"adguard-admin/agent/internal/activation"
	"adguard-admin/agent/internal/capabilities"
)

func authorize(t *testing.T, kinds ...string) {
	t.Helper()
	st := &activation.Store{Path: t.TempDir() + "/a.json"}
	var gs []activation.Grant
	for _, k := range kinds {
		gs = append(gs, activation.Grant{Kind: k, Scope: activation.ScopeTest, ID: "t-1", Expires: time.Now().Add(time.Hour)})
	}
	if err := st.Replace(gs); err != nil {
		t.Fatal(err)
	}
	activation.Install(st)
	t.Cleanup(func() { activation.Install(nil) })
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestTheBinaryContainsEveryKindButAuthorizesNone(t *testing.T) {
	for _, c := range []string{capabilities.IPVSDoTProbeV1, capabilities.IPVSDoHV1, capabilities.IPVSDoQV1} {
		if !contains(capabilities.Artifact(), c) {
			t.Fatalf("the artifact must contain %s", c)
		}
		if contains(capabilities.Effective(), c) {
			t.Fatalf("a binary that contains %s must not list it as effective without authorization", c)
		}
	}
	if err := decodeErr(t, explicitSpec(dnsDoQ)); err == nil || !strings.Contains(err.Error(), "not available") {
		t.Fatalf("got %v", err)
	}
}

func TestAnAuthorizationOpensOnlyItsOwnKind(t *testing.T) {
	authorize(t, "doq")
	if !contains(capabilities.Effective(), capabilities.IPVSDoQV1) || contains(capabilities.Effective(), capabilities.IPVSDoTProbeV1) || contains(capabilities.Effective(), capabilities.IPVSDoHV1) {
		t.Fatalf("effective = %v", capabilities.Effective())
	}
	if err := decodeErr(t, explicitSpec(dnsDoQ)); err != nil {
		t.Fatalf("an authorized DoQ spec must decode: %v", err)
	}
	if err := decodeErr(t, explicitSpec(dnsDoTDoQ)); err == nil {
		t.Fatal("a DoQ authorization must not open DoT")
	}
}

func TestEachKindNeedsItsOwnAuthorization(t *testing.T) {
	for _, k := range []struct{ kind, spec string }{{"dot", dnsDoT}, {"doh", dnsDoH}, {"doq", dnsDoQ}} {
		authorize(t, k.kind)
		if err := decodeErr(t, explicitSpec(k.spec)); err != nil {
			t.Errorf("%s authorized but refused: %v", k.kind, err)
		}
		for _, other := range []struct{ kind, spec string }{{"dot", dnsDoT}, {"doh", dnsDoH}, {"doq", dnsDoQ}} {
			if other.kind != k.kind && decodeErr(t, explicitSpec(other.spec)) == nil {
				t.Errorf("%s authorization opened %s", k.kind, other.kind)
			}
		}
	}
}

func TestRevokingAnAuthorizationClosesTheGateAndKeepsTheConfiguredFile(t *testing.T) {
	authorize(t, "doq")
	e := newTxnEnv(t)
	e.must(e.explicit(dnsDoQ))
	conf := e.active()
	activation.Install(nil) // revoked
	if err := decodeErr(t, explicitSpec(dnsDoQ)); err == nil {
		t.Fatal("a revoked kind still decoded")
	}
	if e.active() != conf || !strings.Contains(e.active(), "--proto doq") {
		t.Fatal("revoking removed or changed the configured service")
	}
	// The director's own gate (R1.1) now keeps it out of MASTER: the file needs a capability it no longer lists.
	if p := ServiceProblems(conf, listingFor(conf), capabilitySupported); len(p) == 0 {
		t.Fatal("a revoked protocol would still pass the VRRP gate")
	}
}
