package keepalived

import (
	"errors"
	"net"
	"testing"
	"time"

	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/services"
)

// runtimeRole is a Role whose host answers `systemctl is-active` and the standalone
// `verify-services` process from the given values, and which owns the given VIP addresses.
func runtimeRole(active bool, gate error, owned ...string) *Role {
	f := &execx.Fake{Handler: func(name string, args []string) execx.Result {
		switch {
		case name == "systemctl":
			if !active {
				return execx.Result{Err: errors.New("inactive")}
			}
		case len(args) > 0 && args[0] == "verify-services":
			if gate != nil {
				return execx.Result{Stderr: gate.Error(), Err: gate}
			}
		}
		return execx.Result{}
	}}
	r := &Role{Host: services.Host{R: f}, ConfPath: "/etc/keepalived/keepalived.conf"}
	r.Now = func() time.Time { return time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC) }
	r.Interfaces = func() ([]net.Interface, error) { return []net.Interface{{Name: "ens33"}}, nil }
	r.Addrs = func(net.Interface) ([]net.Addr, error) {
		var out []net.Addr
		for _, o := range owned {
			ip, n, _ := net.ParseCIDR(o)
			n.IP = ip
			out = append(out, n)
		}
		return out, nil
	}
	return r
}

func rt(t *testing.T, r *Role) map[string]any {
	t.Helper()
	return r.runtimeEvidence(t.Context(), &Spec{VIP: "10.0.1.165/24", VIP6: "2a02:a469:614a:1001::165/64"})
}

func owns(m map[string]any, fam string) bool {
	return m["vip"].(map[string]any)[fam].(map[string]any)["owner"].(bool)
}

func TestRuntimeEvidenceDistinguishesMasterBackupFaultAndStopped(t *testing.T) {
	both := []string{"10.0.1.165/24", "2a02:a469:614a:1001::165/64"}
	gateErr := errors.New("virtual service TCP 10.0.1.165:853 is not programmed")
	for _, c := range []struct {
		name   string
		role   *Role
		vrrp   string
		elig   string
		v4, v6 bool
	}{
		{"healthy master", runtimeRole(true, nil, both...), "master", "eligible", true, true},
		{"healthy backup", runtimeRole(true, nil), "backup", "eligible", false, false},
		// The live TEST outage: keepalived running, every IPVS service present, gate failing, no VIPs.
		{"fault with gate failing", runtimeRole(true, gateErr), "fault", "ineligible", false, false},
		{"stopped", runtimeRole(false, nil), "stopped", "unknown", false, false},
		{"eligible, only IPv4", runtimeRole(true, nil, both[0]), "inconsistent", "eligible", true, false},
		{"eligible, only IPv6", runtimeRole(true, nil, both[1]), "inconsistent", "eligible", false, true},
	} {
		m := rt(t, c.role)
		if m["vrrp_state"] != c.vrrp || m["eligibility"].(map[string]any)["state"] != c.elig {
			t.Errorf("%s: vrrp %v eligibility %v", c.name, m["vrrp_state"], m["eligibility"])
		}
		if owns(m, "ipv4") != c.v4 || owns(m, "ipv6") != c.v6 {
			t.Errorf("%s: ownership %v", c.name, m["vip"])
		}
		if m["vrrp_state_source"] != "derived" || m["checked_at"] != "2026-12-15T10:00:00Z" {
			t.Errorf("%s: provenance %v", c.name, m)
		}
	}
}

func TestEligibilityIsTheStandaloneProcessNotTheAgentsOwnView(t *testing.T) {
	r := runtimeRole(true, errors.New("not authorized"))
	rt(t, r)
	f := r.Host.R.(*execx.Fake)
	found := false
	for _, c := range f.Calls {
		if len(c.Args) > 0 && c.Args[0] == "verify-services" {
			found = true
			if !contains(c.Args, "--conf") || c.Args[len(c.Args)-2] == "" {
				t.Fatalf("args %v", c.Args)
			}
		}
	}
	if !found {
		t.Fatal("eligibility must come from running the verify-services command as its own process")
	}
}

func TestAnUnrunnableGateIsUnknownNotEligible(t *testing.T) {
	r := runtimeRole(true, nil)
	r.Host.R.(*execx.Fake).Programs = map[string]bool{} // no executable anywhere
	m := rt(t, r)
	if m["eligibility"].(map[string]any)["state"] == "eligible" {
		t.Fatalf("a gate that cannot be run is never eligible: %v", m["eligibility"])
	}
}
