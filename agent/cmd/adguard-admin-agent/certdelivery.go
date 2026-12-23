package main

import (
	"context"
	"log"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"adguard-admin/agent/internal/activation"
	"adguard-admin/agent/internal/capabilities"
	"adguard-admin/agent/internal/certdeliver"
	"adguard-admin/agent/internal/certstore"
	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/dnsprobe"
	"adguard-admin/agent/internal/roles"
	"adguard-admin/agent/internal/roles/adguard"
	"adguard-admin/agent/internal/roles/certificates"
	"adguard-admin/agent/internal/roles/dohgateway"
	"adguard-admin/agent/internal/roles/keepalived"
	"adguard-admin/agent/internal/services"
	"adguard-admin/agent/internal/sysinfo"
)

// newCertDelivery wires managed certificate delivery (R6.4.3) to this host. It has the same gate as the certificates role: without an
// operator's grant every delivery is refused and the capability is not even listed. It is also refused on an IPVS director, whatever the
// manager says: the wildcard key does not go there.
func newCertDelivery(ctx context.Context, d config.Dirs, cfg *config.Agent, mgr *roles.Manager, host services.Host, logger *log.Logger) *certdeliver.Engine {
	allowed := func() bool { return certificates.Available || activation.Any() }
	capabilities.RegisterDynamic(func() []string {
		if allowed() {
			return []string{certdeliver.Capability}
		}
		return nil
	})
	return &certdeliver.Engine{
		Store: &certstore.Store{Dir: d.Certs()}, StatePath: filepath.Join(d.State, "cert-delivery.json"), Logger: logger, Ctx: ctx,
		Allowed: allowed, Director: func() bool { return isIPVSDirector(mgr) },
		Targets:       func() []certdeliver.Target { return deliveryTargets(mgr, cfg.Address, sysinfo.IPv6Addrs()) },
		GatewaySocket: certificates.DefaultGatewaySocket,
		Reload:        func() { reloadAdGuard(ctx, mgr, host) },
		ReadableBy:    certdeliver.ReadableBy,
		ServiceUser:   func() string { return adguardUser(ctx, mgr, host) },
		Mirror:        &certdeliver.Mirror{CertPath: certdeliver.MirrorCertPath, KeyPath: certdeliver.MirrorKeyPath},
	}
}

func isIPVSDirector(m *roles.Manager) bool {
	k, ok := m.Spec("keepalived").(*keepalived.Spec)
	return ok && k.IPVSOn()
}

// deliveryTargets lists what serves a certificate from the store on this host, at the host's own addresses (never a virtual one), and
// AdGuard Home's plain DNS. An encrypted service with no address of a family is listed with an empty address, so it is reported.
func deliveryTargets(m *roles.Manager, own string, v6 []string) []certdeliver.Target {
	var out []certdeliver.Target
	ip4, ip6 := "127.0.0.1", ""
	if a, err := netip.ParseAddr(own); err == nil {
		if a.Unmap().Is4() {
			ip4 = a.Unmap().String()
		} else {
			ip6 = a.String()
		}
	}
	if ip6 == "" && len(v6) > 0 {
		ip6 = v6[0]
	}
	at := func(ip string, port int) string {
		if ip == "" {
			return ""
		}
		return net.JoinHostPort(ip, strconv.Itoa(port))
	}
	if s, ok := m.Spec("adguard").(*adguard.Spec); ok && s != nil && s.Enabled {
		if s.TLS != nil {
			for _, p := range []struct {
				proto string
				port  int
			}{{dnsprobe.DoT, s.TLS.DoTPort}, {dnsprobe.DoQ, s.TLS.DoQPort}} {
				if p.port > 0 {
					out = append(out, certdeliver.Target{Protocol: p.proto, Family: "ipv4", Addr: at(ip4, p.port), TLSName: s.TLS.ServerName},
						certdeliver.Target{Protocol: p.proto, Family: "ipv6", Addr: at(ip6, p.port), TLSName: s.TLS.ServerName})
				}
			}
		}
		out = append(out, certdeliver.Target{Protocol: "dns", Family: "ipv4", Addr: at(ip4, s.DNSPort)})
	}
	if s, ok := m.Spec("doh_gateway").(*dohgateway.Spec); ok && s != nil && s.Enabled {
		seen := map[string]bool{}
		for _, a := range s.Addresses {
			ip, err := netip.ParseAddr(a)
			if err != nil {
				continue
			}
			fam := "ipv6"
			if ip.Unmap().Is4() {
				fam = "ipv4"
			}
			seen[fam] = true
			out = append(out, certdeliver.Target{Protocol: dnsprobe.DoH, Family: fam, Addr: at(ip.String(), s.Port), TLSName: s.TLSName})
		}
		for _, fam := range []string{"ipv4", "ipv6"} {
			if !seen[fam] {
				out = append(out, certdeliver.Target{Protocol: dnsprobe.DoH, Family: fam})
			}
		}
	}
	return out
}

// reloadAdGuard sends SIGHUP, on which AdGuard Home reads its certificate files again without a restart. Only when it is configured to
// serve from the store, and only to the instance this agent manages.
func reloadAdGuard(ctx context.Context, m *roles.Manager, host services.Host) {
	s, ok := m.Spec("adguard").(*adguard.Spec)
	if !ok || s == nil || !s.Enabled || s.TLS == nil {
		return
	}
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if s.InstallMethod == "docker" {
		_, _, _ = host.R.Run(c, "docker", "kill", "--signal=HUP", adguard.ContainerName)
		return
	}
	_, _, _ = host.R.Run(c, "systemctl", "kill", "--signal=HUP", adguard.UnitName)
}

// adguardUser is the user a native AdGuard Home unit runs as; a container or a unit without User= runs as root.
func adguardUser(ctx context.Context, m *roles.Manager, host services.Host) string {
	s, ok := m.Spec("adguard").(*adguard.Spec)
	if !ok || s == nil || !s.Enabled || s.InstallMethod == "docker" {
		return ""
	}
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, _, err := host.R.Run(c, "systemctl", "show", "-p", "User", "--value", adguard.UnitName)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
