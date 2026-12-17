package unbound

import (
	"fmt"
	"strings"
)

// Paths on the host. Env.Root prefixes every one of them in tests.
const (
	ConfDir      = "/etc/unbound/unbound.conf.d"
	FragmentName = "90-adguard-admin.conf"
	Fragment     = ConfDir + "/" + FragmentName
	MainConf     = "/etc/unbound/unbound.conf"
	RootKeyPkg   = "/usr/share/dns/root.key"
	RootKeyLive  = "/var/lib/unbound/root.key"
	RootHints    = "/usr/share/dns/root.hints"
	// Marker is the first line of the fragment: the agent recognizes its own file by it and by the recorded hash.
	Marker = "# Managed by adguard-admin-agent (R6.3 C2). Installed once on a fresh host; this release does not edit it afterwards."
)

// MarkerPrefix is common to the marker written at installation and the one written once the configuration lifecycle (R6.3 C4) has edited the file.
const MarkerPrefix = "# Managed by adguard-admin-agent (R6.3 C2"

// Packages is the exact set C0 showed is required for a working root trust anchor: unbound-anchor and dns-root-data are not optional.
var Packages = []string{"unbound", "unbound-anchor", "dns-root-data"}

func pow2AtLeast(n int) int {
	p := 1
	for p < n {
		p *= 2
	}
	return p
}

// Params is everything the generated fragment depends on, so the same input always gives the same file.
type Params struct {
	Settings Settings
	IPv6     bool // resolved: listen on ::1
	Hints    bool // root.hints exists
	PlanHash string
}

// Generate renders the agent-owned fragment. It lists only loopback interfaces, refuses every other client, never logs queries and
// leaves everything not named here at Unbound's defaults. It contains no secret.
func Generate(p Params) string {
	s := p.Settings
	slabs := pow2AtLeast(s.Threads)
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("%s", Marker)
	w("# plan %s", p.PlanHash)
	w("server:")
	w("    interface: 127.0.0.1")
	if p.IPv6 {
		w("    interface: ::1")
	}
	w("    port: %d", s.Port)
	w("    do-ip4: yes")
	if p.IPv6 {
		w("    do-ip6: yes")
	} else {
		w("    do-ip6: no")
	}
	w("    do-udp: yes")
	w("    do-tcp: yes")
	w("    access-control: 0.0.0.0/0 refuse")
	w("    access-control: ::/0 refuse")
	w("    access-control: 127.0.0.0/8 allow")
	w("    access-control: ::1/128 allow")
	w("    num-threads: %d", s.Threads)
	w("    so-reuseport: yes")
	w("    msg-cache-size: %dm", s.MsgCacheMiB)
	w("    rrset-cache-size: %dm", s.RRsetMiB)
	w("    msg-cache-slabs: %d", slabs)
	w("    rrset-cache-slabs: %d", slabs)
	w("    infra-cache-slabs: %d", slabs)
	w("    key-cache-slabs: %d", slabs)
	w("    prefetch: yes")
	w("    prefetch-key: yes")
	w("    qname-minimisation: yes")
	w("    harden-glue: yes")
	w("    harden-dnssec-stripped: yes")
	w("    harden-below-nxdomain: yes")
	w("    val-clean-additional: yes")
	w("    hide-identity: yes")
	w("    hide-version: yes")
	w("    log-queries: no")
	w("    log-replies: no")
	w("    log-servfail: no")
	if p.Hints {
		w("    root-hints: \"%s\"", RootHints)
	}
	return b.String()
}

// StagedCheck is a standalone configuration that checks the fragment's own options before the package has created its user or its
// trust anchor, so a bad fragment is found before anything is started.
func StagedCheck(fragment string) string {
	return "remote-control:\n    control-enable: no\n    control-use-cert: no\n\nserver:\n    username: \"\"\n    chroot: \"\"\n    directory: \"/\"\n    pidfile: \"\"\n" + strings.TrimPrefix(fragment, strings.SplitN(fragment, "server:\n", 2)[0]+"server:\n")
}
