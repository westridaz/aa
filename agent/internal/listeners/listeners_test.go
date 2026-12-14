package listeners

import (
	"net/netip"
	"strings"
	"testing"
)

func a(s string) netip.Addr { return netip.MustParseAddr(s) }

// A correct backend: VIPs on lo and real addresses are client-facing (both families),
// the gateway owns 443 on each explicitly, AdGuard's admin is loopback, plain DNS is 53.
func good() Plan {
	return Plan{
		ClientAddrs: []netip.Addr{a("192.0.2.53"), a("2001:db8:0:1::53"), a("192.0.2.11"), a("2001:db8:0:1::11")},
		GatewayPort: 443, GatewayOn: true,
		AdminAddr: a("127.0.0.1"), AdminPort: 3000,
		DNSBinds: []netip.Addr{a("192.0.2.53"), a("2001:db8:0:1::53"), a("192.0.2.11"), a("2001:db8:0:1::11")}, DNSPort: 53,
		DoTPort: 853,
	}
}

func classes(p Plan) string {
	var c []string
	for _, x := range p.Check() {
		c = append(c, x.Class)
	}
	return strings.Join(c, ",")
}

func TestACorrectDualStackBackendHasNoProblems(t *testing.T) {
	if err := good().Err(); err != nil {
		t.Fatal(err)
	}
	if rows := good().Table(); len(rows) < 10 {
		t.Fatalf("the table lost listeners: %v", rows)
	}
}

func TestTheAdminInterfaceMustNeverBeReachableOnAClientFacingAddress(t *testing.T) {
	for name, tc := range map[string]struct {
		admin string
		want  string
	}{
		"ipv4 wildcard":         {"0.0.0.0", AdminWildcard},
		"ipv6 wildcard":         {"::", AdminWildcard},
		"on the ipv4 vip":       {"192.0.2.53", AdminClientAddr},
		"on the ipv6 vip":       {"2001:db8:0:1::53", AdminClientAddr},
		"on the real address":   {"192.0.2.11", AdminClientAddr},
		"on the ipv6 real addr": {"2001:db8:0:1::11", AdminClientAddr},
		"v4-mapped vip":         {"::ffff:192.0.2.53", AdminClientAddr},
	} {
		t.Run(name, func(t *testing.T) {
			p := good()
			p.AdminAddr = a(tc.admin)
			if !strings.Contains(classes(p), tc.want) {
				t.Fatalf("got %q, want %s", classes(p), tc.want)
			}
		})
	}
	for _, ok := range []string{"127.0.0.1", "::1", "127.0.0.2", "198.51.100.9"} {
		p := good()
		p.AdminAddr = a(ok)
		if err := p.Err(); err != nil {
			t.Fatalf("admin on %s: %v", ok, err)
		}
	}
}

func TestPortsMustNotCollide(t *testing.T) {
	p := good()
	p.AdminPort = 443
	if c := classes(p); !strings.Contains(c, AdminPortClash) {
		t.Fatal(c)
	}
	p = good()
	p.HTTPSPort = 443
	if c := classes(p); !strings.Contains(c, HTTPSPortOnGW) {
		t.Fatal(c)
	}
	// AdGuard's own DoT on 853 next to a wildcard DNS bind is fine; a gateway on 853 is not.
	p = good()
	p.GatewayPort = 853
	p.DNSBinds = []netip.Addr{a("0.0.0.0")}
	if c := classes(p); !strings.Contains(c, PortConflict) {
		t.Fatalf("a gateway on the DoT port next to a wildcard DoT bind passed: %q", c)
	}
	// A DoQ port is UDP, so it does not collide with the TCP gateway on the same number.
	p = good()
	p.DoQPort = 443
	if err := p.Err(); err != nil {
		t.Fatalf("UDP 443 (DoQ) next to TCP 443 (gateway): %v", err)
	}
}

func TestTheGatewayNeverBindsAWildcardAndNeedsAnAddress(t *testing.T) {
	p := good()
	p.ClientAddrs = append(p.ClientAddrs, a("0.0.0.0"))
	if c := classes(p); !strings.Contains(c, GatewayWildcard) {
		t.Fatal(c)
	}
	p = good()
	p.ClientAddrs = nil
	if c := classes(p); !strings.Contains(c, GatewayNoAddress) {
		t.Fatal(c)
	}
}

func TestIPv4AndIPv6ListenersCoexistOnTheSamePort(t *testing.T) {
	p := good()
	// 443 on an IPv4 VIP and on an IPv6 VIP belong to the same owner and do not conflict.
	if err := p.Err(); err != nil {
		t.Fatal(err)
	}
	// A specific IPv4 address and a different IPv6 wildcard-free address never overlap.
	if overlap(a("192.0.2.1"), a("2001:db8::1")) {
		t.Fatal("different families overlap")
	}
	if !overlap(a("0.0.0.0"), a("192.0.2.1")) || !overlap(a("::"), a("192.0.2.1")) || !overlap(a("::"), a("2001:db8::1")) {
		t.Fatal("wildcards must overlap the addresses they cover")
	}
	if overlap(a("0.0.0.0"), a("2001:db8::1")) {
		t.Fatal("an IPv4 wildcard covers no IPv6 address")
	}
}

func TestADisabledGatewayHasNoGatewayRulesButStillRefusesBadPorts(t *testing.T) {
	p := good()
	p.GatewayOn = false
	p.AdminAddr = a("0.0.0.0") // not a gateway concern while there is no gateway
	if err := p.Err(); err != nil {
		t.Fatal(err)
	}
	p.DNSPort = 0
	if c := classes(p); !strings.Contains(c, BadPort) {
		t.Fatal(c)
	}
}

func TestTheEarlierPort3000ProvisioningConflictIsDetected(t *testing.T) {
	// The first-run wizard listens on a wildcard :3000. A gateway on 3000 or an admin
	// wildcard on 3000 next to client addresses is refused.
	p := good()
	p.GatewayPort = 3000
	if c := classes(p); !strings.Contains(c, AdminPortClash) {
		t.Fatal(c)
	}
	p = good()
	p.AdminAddr = a("0.0.0.0")
	if c := classes(p); !strings.Contains(c, AdminWildcard) {
		t.Fatal(c)
	}
}

func TestProblemsAreStableAndDeduplicated(t *testing.T) {
	p := good()
	p.AdminAddr = a("0.0.0.0")
	p.HTTPSPort = 8443
	x, y := p.Check(), p.Check()
	if len(x) != len(y) {
		t.Fatal("unstable")
	}
	for i := range x {
		if x[i] != y[i] {
			t.Fatal("unstable order")
		}
		if i > 0 && x[i] == x[i-1] {
			t.Fatal("duplicate problem")
		}
	}
}
