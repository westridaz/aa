package adguard

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"

	"adguard-admin/agent/internal/roles/unbound"
)

// DNS bind policy (R6.3 C2 live finding, 16 December 2026).
//
// A fresh Ubuntu Server runs systemd-resolved, whose stub listens on 127.0.0.53:53 and 127.0.0.54:53. The spec's default DNS bind is the
// wildcard 0.0.0.0, and the kernel does not let a wildcard socket share port 53 with those two sockets, so AdGuard Home's first-run wizard
// answered "listen udp 0.0.0.0:53: bind: address already in use" and the host never got past the setup page.
//
// The policy, applied identically to the native and the host-network container installs:
//
//   - nothing else listens on the DNS port: the spec is used exactly as given (a wildcard stays a wildcard); every host that works today is unchanged
//   - only loopback aliases (127.x other than 127.0.0.1, in practice the systemd-resolved stub) are in the way of a wildcard: AdGuard Home is bound to the
//     host's own explicit, stable addresses instead (IPv4 and IPv6, each VIP the host holds on lo, plus 127.0.0.1 and ::1), systemd-resolved
//     and /etc/resolv.conf are left alone, and the report says so
//   - anything else on the port (a wildcard listener, a listener on an address AdGuard Home would use) is a genuine conflict: nothing is
//     changed and the error names the program, its address and its pid
//
// AdGuard Home's own sockets never count as conflicts (it may already be running), so a configured host is never re-planned because of itself.

type bindPlan struct {
	Binds    []string // the bind_hosts to configure
	Explicit bool     // derived from a wildcard because of the resolver stub
	Note     string   // what was decided, for the progress report
}

func isWildcard(a string) bool { return a == "0.0.0.0" || a == "::" || a == "*" || a == "" }

// planDNSBinds applies the policy above to the spec's bind addresses.
func (r *Role) planDNSBinds(ctx context.Context, s *Spec) (bindPlan, error) {
	plan := bindPlan{Binds: s.DNSBind}
	out, _, err := r.Host.R.Run(ctx, "ss", "-H", "-lntup")
	if err != nil || len(out) == 0 {
		return plan, nil // cannot look: keep today's behaviour, the wizard's own check still protects the host
	}
	var foreign []unbound.Listener
	for _, l := range unbound.ParseSS(out) {
		if l.Port == s.DNSPort && !strings.HasPrefix(l.Process, "AdGuardHome") {
			foreign = append(foreign, l)
		}
	}
	if len(foreign) == 0 {
		return plan, nil
	}
	hasWild := false
	for _, b := range s.DNSBind {
		hasWild = hasWild || isWildcard(b)
	}
	var stubs []string // loopback aliases held by other programs, normally the systemd-resolved stub
	seenStub := map[string]bool{}
	for _, l := range foreign {
		switch {
		case isLoopbackAlias(l):
			// 127.0.0.53 and 127.0.0.54 are not addresses anyone queries AdGuard Home on; they only block a wildcard bind.
			if !hasWild {
				continue
			}
			key := l.Process + " " + l.Addr
			if !seenStub[key] {
				seenStub[key] = true
				stubs = append(stubs, key)
			}
		case isLinkLocal(l.Addr):
		case isWildcard(l.Addr):
			return plan, conflictError(l, s.DNSPort) // clashes with every address
		case hasWild || bindsAddr(s.DNSBind, l.Addr):
			return plan, conflictError(l, s.DNSPort) // a real address AdGuard Home would use
		}
	}
	if !hasWild || len(stubs) == 0 {
		return plan, nil
	}
	addrs, err := r.hostAddrs()
	if err != nil {
		return plan, fmt.Errorf("%s hold port %d and this host's own addresses could not be listed (%v), so AdGuard Home cannot be given explicit addresses", strings.Join(stubs, ", "), s.DNSPort, err)
	}
	binds := explicitBinds(addrs, s.DNSBind)
	if len(binds) == 0 {
		return plan, fmt.Errorf("%s hold port %d and this host has no stable address to bind AdGuard Home to", strings.Join(stubs, ", "), s.DNSPort)
	}
	plan.Binds, plan.Explicit = binds, true
	plan.Note = fmt.Sprintf("%s hold port %d, so AdGuard Home is bound to explicit addresses (%s) instead of the wildcard; the resolver service and /etc/resolv.conf are left unchanged",
		strings.Join(stubs, ", "), s.DNSPort, strings.Join(binds, ", "))
	return plan, nil
}

// isLoopbackAlias is a listener on 127.x.x.x other than 127.0.0.1 (the systemd-resolved stub is 127.0.0.53 and 127.0.0.54).
func isLoopbackAlias(l unbound.Listener) bool {
	a, err := netip.ParseAddr(l.Addr)
	return err == nil && a.Is4() && a.IsLoopback() && a != netip.MustParseAddr("127.0.0.1")
}

func isLinkLocal(addr string) bool {
	a, err := netip.ParseAddr(addr)
	return err == nil && a.IsLinkLocalUnicast()
}

func bindsAddr(binds []string, addr string) bool {
	for _, b := range binds {
		if b == addr {
			return true
		}
	}
	return false
}

func conflictError(l unbound.Listener, port int) error {
	who := l.Process
	if who == "" {
		who = "another program"
	}
	where := l.Addr
	if isWildcard(l.Addr) {
		where = "every address"
	}
	return fmt.Errorf("port %d is already in use on %s by %s; AdGuard Home was not changed. Stop that program or move it to another port (for example `ss -lntup | grep ':%d '` shows it), then retry; systemd-resolved alone is handled automatically",
		port, where, who, port)
}

// explicitBinds builds the explicit list: the host's stable IPv4 addresses (VIPs held on lo included), 127.0.0.1, its stable global IPv6
// addresses and ::1 when the host has them, plus any non-wildcard address the spec already named.
func explicitBinds(addrs []netip.Addr, spec []string) []string {
	var v4, v6 []string
	loop4, loop6 := false, false
	for _, a := range addrs {
		switch {
		case a == netip.MustParseAddr("127.0.0.1"):
			loop4 = true
		case a == netip.IPv6Loopback():
			loop6 = true
		case a.IsLoopback(), a.IsLinkLocalUnicast(), a.IsMulticast(), a.IsUnspecified():
		case a.Is4():
			v4 = append(v4, a.String())
		default:
			v6 = append(v6, a.String())
		}
	}
	sort.Strings(v4)
	sort.Strings(v6)
	out := append([]string(nil), v4...)
	if loop4 {
		out = append(out, "127.0.0.1")
	}
	out = append(out, v6...)
	if loop6 {
		out = append(out, "::1")
	}
	for _, b := range spec {
		if !isWildcard(b) && !bindsAddr(out, b) {
			out = append(out, b)
		}
	}
	return out
}

// hostAddrs lists the addresses assigned to this host: IPv4 as the kernel reports them, IPv6 without privacy (temporary), deprecated,
// tentative or DAD-failed addresses, because those change or are about to go away and a bind to one would break after a reboot.
func (r *Role) hostAddrs() ([]netip.Addr, error) {
	if r.HostAddrs != nil {
		return r.HostAddrs()
	}
	return systemAddrs()
}

func systemAddrs() ([]netip.Addr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, i := range ifaces {
		if i.Flags&net.FlagUp == 0 || containerBridge(i.Name) {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
				if ip, ok := netip.AddrFromSlice(n.IP.To4()); ok {
					out = append(out, ip)
				}
			}
		}
	}
	if raw, err := os.ReadFile("/proc/net/if_inet6"); err == nil {
		out = append(out, parseIfInet6(string(raw))...)
	} else {
		for _, i := range ifaces {
			if i.Flags&net.FlagUp == 0 || containerBridge(i.Name) {
				continue
			}
			addrs, _ := i.Addrs()
			for _, a := range addrs {
				if n, ok := a.(*net.IPNet); ok && n.IP.To4() == nil {
					if ip, ok := netip.AddrFromSlice(n.IP); ok {
						out = append(out, ip)
					}
				}
			}
		}
	}
	return out, nil
}

// parseIfInet6 reads /proc/net/if_inet6 ("<32 hex> ifindex prefix scope flags name"), keeping ::1 and the stable global addresses of every
// interface, loopback included (a VIP held on lo is one).
func parseIfInet6(text string) []netip.Addr {
	const temporary, dadFailed, deprecated, tentative = 0x01, 0x08, 0x20, 0x40
	var out []netip.Addr
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) != 6 || len(f[0]) != 32 || containerBridge(f[5]) {
			continue
		}
		raw, err := hex.DecodeString(f[0])
		if err != nil {
			continue
		}
		ip, _ := netip.AddrFromSlice(raw)
		if ip == netip.IPv6Loopback() {
			out = append(out, ip)
			continue
		}
		flags, err := strconv.ParseUint(f[4], 16, 32)
		if err != nil || flags&(temporary|dadFailed|deprecated|tentative) != 0 || !ip.IsGlobalUnicast() {
			continue
		}
		out = append(out, ip)
	}
	return out
}

// containerBridge is an interface of a container or VM runtime (docker0, br-xxxx, veth, virbr0, cni0, flannel, calico...). Their addresses appear
// when the runtime starts, which can be after AdGuard Home at boot, and nobody queries a DNS backend on them, so an explicit bind list leaves them out.
func containerBridge(name string) bool {
	for _, p := range []string{"docker", "br-", "veth", "virbr", "cni", "flannel", "cali", "cilium", "kube", "lxcbr", "lxdbr", "podman"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}
