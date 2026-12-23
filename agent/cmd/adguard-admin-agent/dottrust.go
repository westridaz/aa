package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"adguard-admin/agent/internal/activation"
	"adguard-admin/agent/internal/aghtrust"
	"adguard-admin/agent/internal/aghyaml"
	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/roles"
	"adguard-admin/agent/internal/roles/adguard"
	"adguard-admin/agent/internal/roles/unbounddot"
	"adguard-admin/agent/internal/services"
)

const adguardYAML = "/opt/AdGuardHome/AdGuardHome.yaml"

// newDotTrust wires AdGuard Home's trust in the private DoT CA (R6.4.4) and gives the DoT role AdGuard Home's own view of names.
func newDotTrust(d config.Dirs, m *roles.Manager, host services.Host, dot *unbounddot.Role) *aghtrust.Env {
	e := &aghtrust.Env{
		Run: host.R, Unit: adguard.UnitName, StatePath: filepath.Join(d.State, "unbound-dot", "trust.json"),
		Native: func() (bool, string) {
			s, ok := m.Spec("adguard").(*adguard.Spec)
			switch {
			case !ok || s == nil || !s.Enabled:
				return false, "this agent does not manage an AdGuard Home on this host"
			case s.InstallMethod != "bare_metal":
				return false, "AdGuard Home runs in a container here; local DNS-over-TLS supports native installations only for now"
			}
			return true, ""
		},
		CA:      dot.Ident.CA,
		Allowed: func() bool { return activation.Authorized("dot") },
		UsesDoT: func() (bool, error) { return usesLocalDoT(adguardYAML) },
		PlainDNS: func(ctx context.Context) (bool, error) {
			return adguardPlainDNS(ctx, adguardYAML)
		},
	}
	dot.Env.Trust = func(ctx context.Context) any { return e.Status(ctx) }
	dot.Env.AdGuard = func(ctx context.Context) (unbounddot.AdGuardView, error) {
		if ok, why := e.Native(); !ok {
			return unbounddot.AdGuardView{}, errors.New(why)
		}
		return adguardView(ctx, e, adguardYAML)
	}
	return e
}

func lookupOf(path string) (aghyaml.Lookup, []byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return aghyaml.Lookup{}, nil, errors.New("AdGuard Home's configuration file cannot be read")
	}
	l, err := aghyaml.ReadLookup(raw)
	return l, raw, err
}

func usesLocalDoT(path string) (bool, error) {
	l, _, err := lookupOf(path)
	if err != nil {
		return false, err
	}
	up := l.Upstreams
	if l.File != "" {
		b, err := os.ReadFile(l.File)
		if err != nil {
			return false, err
		}
		up = append(up, strings.Split(string(b), "\n")...)
	}
	for _, u := range up {
		if !strings.HasPrefix(strings.TrimSpace(u), "#") && strings.Contains(u, "tls://") && strings.Contains(u, ":"+strconv.Itoa(unbounddot.Port)) {
			return true, nil
		}
	}
	return false, nil
}

// adguardView reads, from the running process, which "/" it sees and whether it asks the hosts file first.
func adguardView(ctx context.Context, e *aghtrust.Env, yaml string) (unbounddot.AdGuardView, error) {
	pid, err := e.MainPID(ctx)
	if err != nil {
		return unbounddot.AdGuardView{}, err
	}
	l, _, err := lookupOf(yaml)
	if err != nil {
		return unbounddot.AdGuardView{}, err
	}
	args, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return unbounddot.AdGuardView{}, err
	}
	hosts := l.HostsFile
	for _, a := range strings.Split(string(args), "\x00") {
		if a == "--no-etc-hosts" {
			hosts = false
		}
	}
	return unbounddot.AdGuardView{Root: fmt.Sprintf("/proc/%d/root", pid), HostsFirst: hosts}, nil
}

// adguardPlainDNS asks AdGuard Home a real question where its configuration says it listens.
func adguardPlainDNS(ctx context.Context, yaml string) (bool, error) {
	raw, err := os.ReadFile(yaml)
	if err != nil {
		return false, errors.New("AdGuard Home's configuration file cannot be read")
	}
	b, err := aghyaml.Read(raw)
	if err != nil {
		return false, err
	}
	host := "127.0.0.1"
	for i, h := range b.DNSBindHosts {
		a, err := netip.ParseAddr(h)
		if err != nil {
			continue
		}
		if a.IsUnspecified() || a.IsLoopback() {
			host = "127.0.0.1"
			if a.IsLoopback() {
				host = a.String()
			}
			break
		}
		if i == 0 {
			host = a.String()
		}
	}
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return unbounddot.AskA(c, net.JoinHostPort(host, strconv.Itoa(b.DNSPort)), "a.root-servers.net.")
}
