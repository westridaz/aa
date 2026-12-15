package keepalived

// R6.2.1: the status API reports runtime evidence for EVERY enabled director configuration. In the live
// TEST deployment the legacy plain-DNS IPVS configuration reported none (the evidence sat inside the
// explicit-service-model branch), so the manager could not confirm plain DNS and showed "unknown" for a
// healthy director. These tests drive Role.Status, the function behind GET /v1/keepalived.

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/roles"
)

type host62 struct {
	active bool
	gate   error // the standalone verify-services outcome
}

func statusRole(t *testing.T, h *host62, v4, v6 bool) *Role {
	t.Helper()
	fake := goldenHost(map[string]int{"dns-a-1": 1, "dns-b-2": 2}, "master sync daemon (mcast=eth0, syncid=53, maxlen=1472)\n")
	base := fake.Handler
	fake.Programs[ProbeBinary] = true
	fake.Handler = func(name string, args []string) execx.Result {
		switch {
		case name == "systemctl" && len(args) > 0 && args[0] == "is-active":
			if !h.active {
				return execx.Result{Err: errors.New("inactive")}
			}
			return execx.Result{}
		case len(args) > 0 && args[0] == "verify-services":
			if h.gate != nil {
				return execx.Result{Stderr: h.gate.Error(), Err: h.gate}
			}
			return execx.Result{}
		}
		return base(name, args)
	}
	r := goldenRole(t, fake, false, false)
	r.Addrs = func(i net.Interface) ([]net.Addr, error) {
		own := fakeAddrs(false)
		out, _ := own(i)
		if i.Name == "lo" {
			return out, nil
		}
		for _, c := range []struct {
			on bool
			s  string
		}{{v4, "192.0.2.53/24"}, {v6, "2001:db8:0:1::53/64"}} {
			if c.on {
				ip, n, _ := net.ParseCIDR(c.s)
				n.IP = ip
				out = append(out, n)
			}
		}
		return out, nil
	}
	return r
}

func legacySpec(t *testing.T) *Spec {
	return decodeGolden(t, goldenDualSpec(`"address":"`+gv4A+`","address6":"`+gv6A+`"`, `"address":"`+gv4B+`","address6":"`+gv6B+`"`))
}

func status(t *testing.T, r *Role, s *Spec) map[string]any {
	t.Helper()
	out, err := r.Status(context.Background(), s, roles.Common{State: "ready", DesiredHash: "d", AppliedHash: "d"})
	if err != nil {
		t.Fatal(err)
	}
	return out.(map[string]any)
}

func rtOf(t *testing.T, st map[string]any) map[string]any {
	t.Helper()
	rt, ok := st["runtime"].(map[string]any)
	if !ok {
		t.Fatalf("a configured director must report runtime evidence: %v", st)
	}
	return rt
}

func owner(rt map[string]any, fam string) bool {
	return rt["vip"].(map[string]any)[fam].(map[string]any)["owner"].(bool)
}

func TestLegacyPlainDNSReportsRuntimeEvidenceWithBothVIPsHeld(t *testing.T) {
	s := legacySpec(t)
	if s.IPVS.Explicit {
		t.Fatal("this must be the legacy (non-explicit) model")
	}
	st := status(t, statusRole(t, &host62{active: true}, true, true), s)
	rt := rtOf(t, st)
	if rt["vrrp_state"] != "master" || !owner(rt, "ipv4") || !owner(rt, "ipv6") || rt["eligibility"].(map[string]any)["state"] != "eligible" {
		t.Fatalf("%v", rt)
	}
	if rt["checked_at"] != "2026-12-13T12:00:00Z" || rt["vrrp_state_source"] != "derived" {
		t.Fatalf("freshness and provenance: %v", rt)
	}
	// The explicit-model fields stay conditional: a legacy configuration never claims them.
	for _, k := range []string{"service_model", "applied_services", "service_verification"} {
		if _, has := st[k]; has {
			t.Fatalf("legacy status must not carry %s", k)
		}
	}
	if st["vip_owner"] != true || st["vip6_owner"] != true {
		t.Fatalf("existing fields are unchanged: %v", st)
	}
}

func TestLegacyPlainDNSWithNeitherVIPHeldIsABackupNotAnOutageClaim(t *testing.T) {
	rt := rtOf(t, status(t, statusRole(t, &host62{active: true}, false, false), legacySpec(t)))
	if rt["vrrp_state"] != "backup" || owner(rt, "ipv4") || owner(rt, "ipv6") {
		t.Fatalf("%v", rt)
	}
}

func TestHealthyBackupAndPartialOwnership(t *testing.T) {
	rt := rtOf(t, status(t, statusRole(t, &host62{active: true}, true, false), legacySpec(t)))
	if rt["vrrp_state"] != "inconsistent" || !owner(rt, "ipv4") || owner(rt, "ipv6") {
		t.Fatalf("IPv4 only: %v", rt)
	}
	rt = rtOf(t, status(t, statusRole(t, &host62{active: true}, false, true), legacySpec(t)))
	if rt["vrrp_state"] != "inconsistent" || owner(rt, "ipv4") || !owner(rt, "ipv6") {
		t.Fatalf("IPv6 only: %v", rt)
	}
}

func TestStoppedKeepalivedIsReportedStoppedWhateverTheAddressesSay(t *testing.T) {
	rt := rtOf(t, status(t, statusRole(t, &host62{active: false}, true, true), legacySpec(t)))
	if rt["vrrp_state"] != "stopped" || rt["keepalived_active"] != false {
		t.Fatalf("%v", rt)
	}
	if e := rt["eligibility"].(map[string]any)["state"]; e == "eligible" {
		t.Fatal("a stopped keepalived is never eligible")
	}
}

func TestMissingIPVSServicesMakeTheDirectorFaultNotMaster(t *testing.T) {
	gate := errors.New("virtual service TCP 192.0.2.53:53 is not programmed")
	rt := rtOf(t, status(t, statusRole(t, &host62{active: true, gate: gate}, false, false), legacySpec(t)))
	e := rt["eligibility"].(map[string]any)
	if rt["vrrp_state"] != "fault" || e["state"] != "ineligible" || !strings.Contains(e["reason"].(string), "not programmed") {
		t.Fatalf("%v", rt)
	}
}

func TestEvidenceIsGatheredFreshOnEveryStatusRequest(t *testing.T) {
	h := &host62{active: true}
	r := statusRole(t, h, true, true)
	s := legacySpec(t)
	if rtOf(t, status(t, r, s))["vrrp_state"] != "master" {
		t.Fatal("master")
	}
	h.gate = errors.New("not programmed") // the world changes between two collections
	if rtOf(t, status(t, r, s))["vrrp_state"] != "fault" {
		t.Fatal("a later status must not replay the earlier evidence")
	}
	h.gate = nil
	if rtOf(t, status(t, r, s))["vrrp_state"] != "master" {
		t.Fatal("recovery is reported on the next collection")
	}
}

func TestExplicitEncryptedConfigurationStillReportsBothThings(t *testing.T) {
	unlockEncrypted(t)
	s := decodeGolden(t, explicitSpec(withDoT))
	r := statusRole(t, &host62{active: true}, true, true)
	st := status(t, r, s)
	if _, ok := st["runtime"].(map[string]any); !ok {
		t.Fatalf("explicit configuration must report runtime evidence: %v", st)
	}
	if st["service_model"] != "explicit" {
		t.Fatalf("explicit fields are unchanged: %v", st)
	}
}

func TestTransitionsBetweenPlainAndEncryptedNeverDropTheEvidence(t *testing.T) {
	unlockEncrypted(t)
	r := statusRole(t, &host62{active: true}, true, true)
	for i, s := range []*Spec{legacySpec(t), decodeGolden(t, explicitSpec(withDoT)), legacySpec(t)} {
		st := status(t, r, s)
		if rtOf(t, st)["vrrp_state"] != "master" {
			t.Fatalf("step %d: %v", i, st)
		}
		_, explicit := st["service_model"]
		if explicit != s.IPVS.Explicit {
			t.Fatalf("step %d: explicit fields follow the configuration (explicit=%v)", i, explicit)
		}
	}
}

func TestADisabledDirectorReportsNoRuntimeEvidence(t *testing.T) {
	r := statusRole(t, &host62{active: true}, true, true)
	if _, has := status(t, r, &Spec{Enabled: false})["runtime"]; has {
		t.Fatal("a disabled role has nothing to report")
	}
}
