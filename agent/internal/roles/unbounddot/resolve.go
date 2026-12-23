package unbounddot

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ResolveRequest asks where a name leads from AdGuard Home's point of view: the hosts file and the bootstrap servers AdGuard Home is
// configured with (or, with none, the system resolver).
type ResolveRequest struct {
	Name      string   `json:"name"`
	Bootstrap []string `json:"bootstrap"`
}

// Source is one place the name was looked up.
type Source struct {
	Kind      string   `json:"kind"` // hosts | bootstrap | system
	Server    string   `json:"server,omitempty"`
	Addresses []string `json:"addresses"`
	Error     string   `json:"error,omitempty"`
}

// ResolveResult is the proof. OK means: at least one source answered, EVERY source that was consulted answered, and every address of every
// source is loopback. Anything else is a reason, never a guess.
type ResolveResult struct {
	Name      string   `json:"name"`
	OK        bool     `json:"ok"`
	Sources   []Source `json:"sources"`
	Addresses []string `json:"addresses"`
	Reasons   []string `json:"reasons,omitempty"`
	// HostsFirst: AdGuard Home itself asks its hosts file first, and that is where the name was found.
	HostsFirst bool `json:"hosts_first,omitempty"`
}

const maxBootstrap = 8

func hostsAddresses(raw []byte, name string) []net.IP {
	var out []net.IP
	for _, line := range strings.Split(string(raw), "\n") {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		for _, h := range f[1:] {
			if strings.EqualFold(h, name) {
				if ip := net.ParseIP(f[0]); ip != nil {
					out = append(out, ip)
				}
			}
		}
	}
	return out
}

func ipStrings(ips []net.IP) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	sort.Strings(out)
	return out
}

// Resolve is read-only. It never writes a hosts entry or changes any resolver setting.
func (r *Role) Resolve(ctx context.Context, req ResolveRequest) ResolveResult {
	res := ResolveResult{Name: req.Name, Sources: []Source{}, Addresses: []string{}}
	name := strings.ToLower(strings.TrimSuffix(req.Name, "."))
	if _, err := validName(name); err != nil {
		res.Reasons = append(res.Reasons, err.Error())
		return res
	}
	if len(req.Bootstrap) > maxBootstrap {
		res.Reasons = append(res.Reasons, fmt.Sprintf("more than %d bootstrap servers; the proof would not cover them all", maxBootstrap))
		return res
	}
	var all []net.IP
	add := func(s Source, ips []net.IP) {
		s.Addresses = ipStrings(ips)
		res.Sources = append(res.Sources, s)
		all = append(all, ips...)
	}
	answered := 0
	// R6.4.4: the hosts file is the one AdGuard Home's own process sees. When that process asks it before any bootstrap server (its default),
	// a name found there is settled: a bootstrap server that does not know this private name is recorded but is no objection. A bootstrap
	// server that gives a public address still is.
	hosts := r.Env.path("/etc/hosts")
	var view AdGuardView
	if r.Env.AdGuard != nil {
		v, err := r.Env.AdGuard(ctx)
		if err != nil {
			res.Reasons = append(res.Reasons, "AdGuard Home's own environment could not be read: "+err.Error())
			return res
		}
		view, hosts = v, r.Env.path(filepath.Join(v.Root, "/etc/hosts"))
	}
	if raw, err := os.ReadFile(hosts); err == nil {
		if ips := hostsAddresses(raw, name); len(ips) > 0 {
			add(Source{Kind: "hosts"}, ips)
			answered++
			res.HostsFirst = view.HostsFirst
		}
	}
	if len(req.Bootstrap) == 0 && !res.HostsFirst {
		var ips []net.IP
		var err error
		if r.Env.SystemLookup != nil {
			ips, err = r.Env.SystemLookup(ctx, name)
		} else {
			ips, err = net.DefaultResolver.LookupIP(ctx, "ip", name)
		}
		s := Source{Kind: "system"}
		if err != nil {
			s.Error = err.Error()
			res.Sources = append(res.Sources, s)
			res.Reasons = append(res.Reasons, "the system resolver could not resolve the name: "+err.Error())
		} else {
			add(s, ips)
			answered++
		}
	}
	for _, b := range req.Bootstrap {
		server := b
		if _, _, err := net.SplitHostPort(b); err != nil {
			server = net.JoinHostPort(strings.Trim(b, "[]"), "53")
		}
		if h, _, _ := net.SplitHostPort(server); net.ParseIP(h) == nil {
			res.Sources = append(res.Sources, Source{Kind: "bootstrap", Server: b, Addresses: []string{}, Error: "not an IP address"})
			res.Reasons = append(res.Reasons, fmt.Sprintf("bootstrap server %q is not an IP address", b))
			continue
		}
		var ips []net.IP
		var failed string
		for _, qt := range []uint16{typeA, typeAAAA} {
			rc, got, err := r.Env.query(ctx, server, name, qt)
			switch {
			case err != nil:
				failed = err.Error()
			case rc != 0:
				failed = fmt.Sprintf("response code %d", rc)
			default:
				ips = append(ips, got...)
			}
		}
		if failed != "" || len(ips) == 0 {
			if failed == "" {
				failed = "no address"
			}
			res.Sources = append(res.Sources, Source{Kind: "bootstrap", Server: b, Addresses: ipStrings(ips), Error: failed})
			if res.HostsFirst {
				continue
			}
			res.Reasons = append(res.Reasons, fmt.Sprintf("bootstrap server %s did not give an address for the name (%s)", b, failed))
			continue
		}
		add(Source{Kind: "bootstrap", Server: b}, ips)
		answered++
	}
	seen, serves := map[string]bool{}, map[string]bool{}
	for _, a := range r.listenAddrs() {
		serves[a] = true
	}
	for _, ip := range all {
		if !ip.IsLoopback() {
			res.Reasons = append(res.Reasons, fmt.Sprintf("the name leads to %s, which is not loopback", ip))
		} else if !serves[ip.String()] {
			res.Reasons = append(res.Reasons, fmt.Sprintf("the name leads to %s, where the DoT listener does not listen", ip))
		}
		if !seen[ip.String()] {
			seen[ip.String()] = true
			res.Addresses = append(res.Addresses, ip.String())
		}
	}
	sort.Strings(res.Addresses)
	if answered == 0 && len(res.Reasons) == 0 {
		res.Reasons = append(res.Reasons, "nothing answered for the name")
	}
	res.OK = len(res.Reasons) == 0 && answered > 0
	return res
}
