package unbounddisc

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
)

// R6.3 OR-1: read-only runtime verification of forwarding.
//
// A host whose remote control is enabled (the stock distribution file says `control-enable: yes`) can have forward and stub zones that
// exist only in the running process, so files alone cannot prove what Unbound does. This asks the running process, with two read-only
// commands in addition to the status command, and calls the forwarding evidence complete only for an ordinary recursive Unbound: no zone
// declared in any file and nothing in the process but the standard root hints. A host with explicit forward or stub zones stays refused,
// because Unbound does not print their ports or flags. It never changes, disables or reloads anything, and it never touches the operator's remote-control settings. Every doubt keeps the
// refusal that existed before: the host stays refused.
//
// What the real commands print (captured on Ubuntu 24.04, Unbound 1.19.2, and kept in testdata/or1):
//
//	list_forwards   `<zone>. IN forward <host.>|<address> ...`            (no port, no #authentication name, no flags)
//	list_stubs      `<zone>. IN stub prime|noprime <host.>|<address> ...` (and always the root hints, see below)
//
// So the proof covers which zones are held and where they send queries (names and addresses). It cannot see the options Unbound does not
// print (forward-tls-upstream, forward-first, forward-no-cache, a port): those are read from the files only, and the result says so.

// ctlIssueMarker is the text of the one discovery issue this verification can resolve.
const ctlIssueMarker = "control-enable is yes:"

// RuntimeEvidence is what the verification found. It is attached to the zone evidence whenever it was attempted.
type RuntimeEvidence struct {
	Attempted bool     `json:"attempted"`
	Verified  bool     `json:"verified"`
	Reason    string   `json:"reason,omitempty"` // why it was not verified, one sentence
	Commands  []string `json:"commands,omitempty"`
	CheckedAt string   `json:"checked_at,omitempty"`
	Forwards  int      `json:"forward_zones"`
	Stubs     int      `json:"stub_zones"`
	RootHints bool     `json:"root_hints"` // the runtime holds the standard root hints as a stub zone for "."
	SetSHA256 string   `json:"set_sha256,omitempty"`
	Scope     string   `json:"scope"` // what is and is not proven
}

const runtimeScope = "ordinary recursive Unbound only: no forward or stub zone is declared in any file and the running process holds none except the standard root hints, at the moment of the check; zones with ports or the forward-tls-upstream, forward-first and forward-no-cache flags are never qualified because Unbound does not print them"

// runtimeZone is one zone as the running process holds it.
type runtimeZone struct {
	kind  string
	name  string
	prime string // stubs only
	hosts []string
	addrs []string
}

var (
	hostRe     = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*\.$`)
	zoneNameRe = regexp.MustCompile(`^(\.|[a-z0-9_*]([a-z0-9_*-]*[a-z0-9_*])?(\.[a-z0-9_*]([a-z0-9_*-]*[a-z0-9_*])?)*\.)$`)
	rootHostRe = regexp.MustCompile(`^[a-m]\.root-servers\.net\.$`)
)

// rootHintAddrs are the addresses of the IANA root servers, including the previous address of b.root that Unbound 1.19 still has compiled in. A
// stub zone for "." is accepted as the root hints only if its every address is in this set, so a runtime-only stub for "." that sends the root
// somewhere else is not mistaken for them. A host with its own root-hints file that lists other addresses stays refused.
var rootHintAddrs = map[string]bool{
	"198.41.0.4": true, "2001:503:ba3e::2:30": true, // a
	"170.247.170.2": true, "199.9.14.201": true, "2801:1b8:10::b": true, "2001:500:200::b": true, // b (new and previous)
	"192.33.4.12": true, "2001:500:2::c": true, // c
	"199.7.91.13": true, "2001:500:2d::d": true, // d
	"192.203.230.10": true, "2001:500:a8::e": true, // e
	"192.5.5.241": true, "2001:500:2f::f": true, // f
	"192.112.36.4": true, "2001:500:12::d0d": true, // g
	"198.97.190.53": true, "2001:500:1::53": true, // h
	"192.36.148.17": true, "2001:7fe::53": true, // i
	"192.58.128.30": true, "2001:503:c27::2:30": true, // j
	"193.0.14.129": true, "2001:7fd::1": true, // k
	"199.7.83.42": true, "2001:500:9f::42": true, // l
	"202.12.27.33": true, "2001:dc3::35": true, // m
}

func normName(n string) string {
	n = strings.ToLower(strings.TrimSpace(n))
	if n == "" {
		return n
	}
	if !strings.HasSuffix(n, ".") {
		n += "."
	}
	return n
}

// normAddr reduces an address as written in a file ("10.0.0.1", "10.0.0.1@853", "10.0.0.1#name", "::1@53#name") to the address Unbound prints.
func normAddr(s string) (string, bool) {
	s, _, _ = strings.Cut(s, "#")
	s, _, _ = strings.Cut(s, "@")
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return "", false
	}
	return a.Unmap().String(), true
}

// parseRuntimeZones reads the output of list_forwards or list_stubs strictly. Anything that is not exactly the documented shape is an error.
func parseRuntimeZones(kind, out string) ([]runtimeZone, error) {
	var zs []runtimeZone
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if strings.TrimSpace(line) == "" && out == "" {
			break
		}
		f := strings.Fields(line)
		min := 3
		if kind == "stub" {
			min = 4
		}
		if len(f) < min || f[1] != "IN" || f[2] != kind {
			return nil, fmt.Errorf("a %s line is not in the expected shape", kind)
		}
		z := runtimeZone{kind: kind, name: strings.ToLower(f[0])}
		if !zoneNameRe.MatchString(z.name) {
			return nil, fmt.Errorf("a %s zone name is not readable", kind)
		}
		rest := f[3:]
		if kind == "stub" {
			z.prime = f[3]
			if z.prime != "prime" && z.prime != "noprime" {
				return nil, errors.New("a stub line has no prime flag")
			}
			rest = f[4:]
		}
		for _, tok := range rest {
			if a, err := netip.ParseAddr(tok); err == nil {
				z.addrs = append(z.addrs, a.Unmap().String())
				continue
			}
			h := strings.ToLower(tok)
			if !hostRe.MatchString(h) {
				return nil, fmt.Errorf("a %s target is neither an address nor a host name", kind)
			}
			z.hosts = append(z.hosts, h)
		}
		if seen[z.name] {
			return nil, fmt.Errorf("the %s zone %s is listed twice", kind, z.name)
		}
		seen[z.name] = true
		sort.Strings(z.hosts)
		sort.Strings(z.addrs)
		zs = append(zs, z)
	}
	return zs, nil
}

// isRootHints is true for the stub zone Unbound creates for the root hints: ".", primed, with only root-server names and root-server addresses.
func isRootHints(z runtimeZone) bool {
	if z.name != "." || z.prime != "prime" || len(z.hosts) == 0 || len(z.addrs) == 0 {
		return false
	}
	for _, h := range z.hosts {
		if !rootHostRe.MatchString(h) {
			return false
		}
	}
	for _, a := range z.addrs {
		if !rootHintAddrs[a] {
			return false
		}
	}
	return true
}

func (z runtimeZone) key() string {
	return z.kind + " " + z.name + " " + strings.Join(z.hosts, ",") + " " + strings.Join(z.addrs, ",")
}

// expectedFromFiles turns the file-derived zones into the shape the runtime prints.
func expectedFromFiles(fz []Zone) (map[string]runtimeZone, error) {
	out := map[string]runtimeZone{}
	for _, z := range fz {
		if z.Kind != "forward" && z.Kind != "stub" {
			return nil, errors.New("a zone clause of an unknown kind")
		}
		rz := runtimeZone{kind: z.Kind, name: normName(z.Name)}
		if !zoneNameRe.MatchString(rz.name) {
			return nil, errors.New("a zone name in the files cannot be compared")
		}
		for _, a := range z.Addrs {
			n, ok := normAddr(a)
			if !ok {
				return nil, errors.New("an address in the files cannot be compared")
			}
			rz.addrs = append(rz.addrs, n)
		}
		for _, h := range z.Hosts {
			n := strings.ToLower(normName(h))
			if !hostRe.MatchString(n) {
				return nil, errors.New("a host name in the files cannot be compared")
			}
			rz.hosts = append(rz.hosts, n)
		}
		rz.hosts, rz.addrs = uniq(rz.hosts), uniq(rz.addrs)
		k := z.Kind + " " + rz.name
		if _, dup := out[k]; dup {
			return nil, fmt.Errorf("the %s zone %s is declared twice in the files", z.Kind, rz.name)
		}
		out[k] = rz
	}
	return out, nil
}

func uniq(s []string) []string {
	sort.Strings(s)
	o := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			o = append(o, v)
		}
	}
	return o
}

// localInterface says whether every control-interface entry is a Unix socket or a loopback address.
func localInterface(vals []string) bool {
	if len(vals) == 0 {
		return false
	}
	for _, v := range vals {
		v = strings.TrimSpace(v)
		if strings.HasPrefix(v, "/") {
			continue
		}
		h, _, _ := strings.Cut(v, "@")
		a, err := netip.ParseAddr(h)
		if err != nil || !a.IsLoopback() {
			return false
		}
	}
	return true
}

func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		s = s[:n]
	}
	return s
}

// verifyRuntime is the whole check. It only reads. Any failure is returned as a not-verified result with one reason.
func verifyRuntime(ctx context.Context, env Env, c Config, fileZones []Zone) RuntimeEvidence {
	now := time.Now
	if env.Now != nil {
		now = env.Now
	}
	ev := RuntimeEvidence{Attempted: true, Scope: runtimeScope}
	fail := func(f string, a ...any) RuntimeEvidence {
		ev.Verified = false
		ev.Reason = oneLine(fmt.Sprintf(f, a...), 300)
		return ev
	}
	// Zones() reads the configuration in light mode (no effective options), so the two options this depends on are asked of the checker here.
	eff := func(opt string) []string {
		if v := c.Effective[opt]; len(v) > 0 {
			return v
		}
		out, _, err := env.Run.Run(ctx, "unbound-checkconf", "-o", opt, MainConfig)
		if err != nil {
			return nil
		}
		var vals []string
		for _, l := range strings.Split(out, "\n") {
			if l = strings.Trim(strings.TrimSpace(l), `"`); l != "" && len(vals) < maxValues {
				vals = append(vals, l)
			}
		}
		return vals
	}
	// R6.3 OR-1 safety correction: only an ordinary recursive Unbound qualifies. A host that declares forward or stub zones is refused
	// BEFORE anything is asked, because the running process does not print a zone's port or its forward-tls-upstream, forward-first and
	// forward-no-cache flags, so what those zones really do cannot be verified by this check.
	if len(fileZones) > 0 {
		return fail("explicit forward or stub zones are declared (%d): the running Unbound does not print their ports or flags, so they cannot be verified while remote control is on; nothing was asked", len(fileZones))
	}
	if e := eff("control-enable"); len(e) == 0 || e[0] != "yes" {
		return fail("the effective control-enable is not yes, so the running process cannot be asked")
	}
	if !localInterface(eff("control-interface")) {
		return fail("the control interface is not a Unix socket or a loopback address; it is not asked")
	}
	run := func(arg string) (string, error) {
		ev.Commands = append(ev.Commands, "unbound-control "+arg)
		out, _, err := env.Run.Run(ctx, "unbound-control", arg)
		if err != nil {
			return "", fmt.Errorf("unbound-control %s failed: %s", arg, oneLine(err.Error(), 120))
		}
		if len(out) >= MaxOutput {
			return "", fmt.Errorf("the answer to %s is longer than the limit and was cut", arg)
		}
		return out, nil
	}
	st, err := run("status")
	if err != nil {
		return fail("%v", err)
	}
	if !strings.Contains(st, "is running") {
		return fail("the control channel did not report a running Unbound")
	}
	fOut, err := run("list_forwards")
	if err != nil {
		return fail("%v", err)
	}
	sOut, err := run("list_stubs")
	if err != nil {
		return fail("%v", err)
	}
	fw, err := parseRuntimeZones("forward", fOut)
	if err != nil {
		return fail("%v", err)
	}
	sb, err := parseRuntimeZones("stub", sOut)
	if err != nil {
		return fail("%v", err)
	}
	want, err := expectedFromFiles(fileZones)
	if err != nil {
		return fail("%v", err)
	}
	var diffs []string
	held := map[string]runtimeZone{}
	for _, z := range append(fw, sb...) {
		if _, declared := want[z.kind+" "+z.name]; !declared && z.kind == "stub" && isRootHints(z) {
			ev.RootHints = true // the standard root hints, not a zone anyone declared
			held[z.kind+" "+z.name] = z
			continue
		}
		held[z.kind+" "+z.name] = z
	}
	for k, w := range want {
		h, ok := held[k]
		switch {
		case !ok:
			diffs = append(diffs, fmt.Sprintf("a file declares the %s zone %s but the running Unbound does not hold it", w.kind, w.name))
		case strings.Join(h.hosts, ",") != strings.Join(w.hosts, ",") || strings.Join(h.addrs, ",") != strings.Join(w.addrs, ","):
			diffs = append(diffs, fmt.Sprintf("the %s zone %s sends queries to different targets in the running Unbound than in the files", w.kind, w.name))
		}
	}
	for k, h := range held {
		if _, ok := want[k]; !ok && !(ev.RootHints && k == "stub .") {
			diffs = append(diffs, fmt.Sprintf("the running Unbound holds the %s zone %s that no file declares", h.kind, h.name))
		}
	}
	if len(diffs) > 0 {
		sort.Strings(diffs)
		if len(diffs) > 3 {
			diffs = append(diffs[:3], fmt.Sprintf("and %d more", len(diffs)-3))
		}
		return fail("%s", strings.Join(diffs, "; "))
	}
	keys := make([]string, 0, len(held))
	for _, z := range held {
		keys = append(keys, z.key())
	}
	sort.Strings(keys)
	ev.Verified = true
	ev.Forwards, ev.Stubs = len(fw), len(sb)
	ev.SetSHA256 = sha256hex(strings.Join(keys, "\n"))
	ev.CheckedAt = now().UTC().Format(time.RFC3339)
	return ev
}
