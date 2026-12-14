// Package listeners models, and checks, every socket a DNS backend opens, so that
// the DoH gateway, AdGuard Home's administration interface, its own DoH/DoT ports,
// plain DNS and a future DoQ never collide and the administration interface can never
// be reached through a client-facing address.
//
// It is pure: it reads no files and opens no sockets. The agent feeds it the addresses
// it was given and the AdGuard Home settings it read, and refuses to apply a change
// whose plan has a problem. It never claims to know what is bound on a live host.
//
// Address model (per backend):
//
//	client-facing:  every VIP the backend holds on lo (IPv4 and IPv6) and its real address(es)
//	gateway:        TCP 443 on each client-facing address, explicit, never a wildcard
//	AdGuard DNS:    dns.bind_hosts : dns.port (plain DNS, and DoT/DoQ when AdGuard serves them)
//	AdGuard admin:  http.address, which must be loopback (or an address no client can reach)
//	AdGuard DoH:    reached only by the gateway on loopback, over the admin web port
//
// Supported deployments: native bare metal, and Docker with host networking. Not
// supported (and refused): Docker bridge networking for AdGuard Home on a backend that
// serves DoH (a published port is DNAT'ed before IPVS and before this plan applies) and
// an administration interface bound to a wildcard or to a client-facing address.
package listeners

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Proto is tcp or udp.
type Proto string

const (
	TCP Proto = "tcp"
	UDP Proto = "udp"
)

// Listener is one socket.
type Listener struct {
	Owner string     // gateway, adguard-admin, adguard-dns, adguard-https, adguard-dot, adguard-doq
	Addr  netip.Addr // the unspecified address means a wildcard of that family
	Port  int
	Proto Proto
}

func (l Listener) String() string {
	return fmt.Sprintf("%s %s/%s", l.Owner, netip.AddrPortFrom(l.Addr, uint16(l.Port)), l.Proto)
}

// Plan is the input.
type Plan struct {
	ClientAddrs []netip.Addr // VIPs on lo and backend real addresses that clients may reach
	GatewayPort int          // 443 by default
	GatewayOn   bool

	AdminAddr netip.Addr // AdGuard http.address host; unspecified for a wildcard
	AdminPort int

	DNSBinds []netip.Addr // AdGuard dns.bind_hosts
	DNSPort  int          // 53

	HTTPSPort int          // AdGuard tls.port_https (0 = off)
	DoTPort   int          // AdGuard tls.port_dns_over_tls (0 = off)
	DoQPort   int          // AdGuard tls.port_dns_over_quic (0 = off)
	DoTBinds  []netip.Addr // defaults to DNSBinds
}

// Problem classes are a fixed vocabulary, safe to log and to report.
const (
	AdminWildcard    = "admin_wildcard"
	AdminClientAddr  = "admin_on_client_address"
	AdminPortClash   = "admin_port_is_a_gateway_port"
	PortConflict     = "port_conflict"
	HTTPSPortOnGW    = "https_port_on_gateway_port"
	GatewayWildcard  = "gateway_wildcard"
	GatewayNoAddress = "gateway_no_address"
	BadPort          = "bad_port"
)

// Problem is one thing wrong with a plan.
type Problem struct{ Class, Detail string }

func (p Problem) Error() string { return p.Class + ": " + p.Detail }

// Listeners expands the plan into the sockets it implies.
func (p Plan) Listeners() []Listener {
	var out []Listener
	if p.GatewayOn {
		for _, a := range p.ClientAddrs {
			out = append(out, Listener{"gateway", a, p.GatewayPort, TCP})
		}
	}
	if p.AdminPort != 0 {
		out = append(out, Listener{"adguard-admin", p.AdminAddr, p.AdminPort, TCP})
	}
	for _, a := range p.DNSBinds {
		out = append(out, Listener{"adguard-dns", a, p.DNSPort, UDP}, Listener{"adguard-dns", a, p.DNSPort, TCP})
	}
	if p.HTTPSPort != 0 {
		// AdGuard serves the admin interface and DoH on this port, on the admin address's family set.
		out = append(out, Listener{"adguard-https", p.AdminAddr, p.HTTPSPort, TCP})
	}
	dot := p.DoTBinds
	if len(dot) == 0 {
		dot = p.DNSBinds
	}
	for _, a := range dot {
		if p.DoTPort != 0 {
			out = append(out, Listener{"adguard-dot", a, p.DoTPort, TCP})
		}
		if p.DoQPort != 0 {
			out = append(out, Listener{"adguard-doq", a, p.DoQPort, UDP})
		}
	}
	return out
}

// overlap reports whether two addresses can be bound on the same port by two sockets
// without one failing: a wildcard overlaps every address of its family, and on Linux
// the IPv6 wildcard also covers IPv4 unless IPV6_V6ONLY is set, which the plan cannot know,
// so it is treated as covering both.
func overlap(a, b netip.Addr) bool {
	a, b = a.Unmap(), b.Unmap()
	if a == b {
		return true
	}
	if a.IsUnspecified() && b.IsUnspecified() {
		return true
	}
	if a.IsUnspecified() {
		return a.Is6() || b.Is4() == a.Is4()
	}
	if b.IsUnspecified() {
		return b.Is6() || a.Is4() == b.Is4()
	}
	return false
}

// Check returns every problem of the plan, in a stable order. No problems means the
// plan is internally consistent, not that the host matches it.
func (p Plan) Check() []Problem {
	var out []Problem
	for _, port := range []struct {
		n string
		v int
		o bool
	}{{"gateway port", p.GatewayPort, !p.GatewayOn}, {"admin port", p.AdminPort, false}, {"dns port", p.DNSPort, false}} {
		if !port.o && (port.v < 1 || port.v > 65535) {
			out = append(out, Problem{BadPort, fmt.Sprintf("%s %d", port.n, port.v)})
		}
	}
	if p.GatewayOn {
		if len(p.ClientAddrs) == 0 {
			out = append(out, Problem{GatewayNoAddress, "the gateway needs at least one explicit client-facing address"})
		}
		for _, a := range p.ClientAddrs {
			if a.IsUnspecified() {
				out = append(out, Problem{GatewayWildcard, "the gateway never binds a wildcard: " + a.String()})
			}
		}
		if p.AdminPort == p.GatewayPort {
			out = append(out, Problem{AdminPortClash, fmt.Sprintf("admin port %d is the gateway port", p.AdminPort)})
		}
		if p.HTTPSPort != 0 && p.HTTPSPort == p.GatewayPort {
			out = append(out, Problem{HTTPSPortOnGW, fmt.Sprintf("tls.port_https %d is the gateway port: AdGuard Home would serve its admin interface there", p.HTTPSPort)})
		}
		// The admin interface must not answer on any client-facing address.
		if p.AdminAddr.IsUnspecified() {
			out = append(out, Problem{AdminWildcard, "the admin interface listens on a wildcard, so every VIP answers it"})
		} else {
			for _, a := range p.ClientAddrs {
				if overlap(p.AdminAddr, a) {
					out = append(out, Problem{AdminClientAddr, "the admin interface listens on the client-facing address " + a.String()})
				}
			}
		}
		if p.HTTPSPort != 0 && p.AdminAddr.IsUnspecified() {
			out = append(out, Problem{AdminWildcard, fmt.Sprintf("tls.port_https %d serves the admin interface on a wildcard", p.HTTPSPort)})
		}
	}
	ls := p.Listeners()
	for i := 0; i < len(ls); i++ {
		for j := i + 1; j < len(ls); j++ {
			a, b := ls[i], ls[j]
			if a.Proto == b.Proto && a.Port == b.Port && a.Owner != b.Owner && overlap(a.Addr, b.Addr) {
				out = append(out, Problem{PortConflict, a.String() + " overlaps " + b.String()})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Class+out[i].Detail < out[j].Class+out[j].Detail })
	return dedupe(out)
}

func dedupe(in []Problem) []Problem {
	var out []Problem
	for i, p := range in {
		if i > 0 && in[i-1] == p {
			continue
		}
		out = append(out, p)
	}
	return out
}

// Err joins the problems into one error, or returns nil.
func (p Plan) Err() error {
	ps := p.Check()
	if len(ps) == 0 {
		return nil
	}
	var parts []string
	for _, q := range ps {
		parts = append(parts, q.Error())
	}
	return fmt.Errorf("unsafe listener plan: %s", strings.Join(parts, "; "))
}

// Table renders the plan for documentation and for status output.
func (p Plan) Table() []string {
	var rows []string
	for _, l := range p.Listeners() {
		rows = append(rows, l.String())
	}
	sort.Strings(rows)
	return rows
}
