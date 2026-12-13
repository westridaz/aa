package keepalived

// A small reader for the keepalived.conf this package renders. It exists for
// two jobs that must not depend on the spec that produced the text: telling
// what kind of change a candidate is compared with the active file, and
// computing what the kernel's IPVS table must look like once it is applied.
// Working from the text means the same code checks a candidate, the file being
// rolled back to, and a file somebody edited by hand.
//
// It understands only the constructs Render emits (top-level blocks, brace
// nesting, the virtual_server and real_server lines). Anything else that
// breaks the nesting makes the text "ambiguous", which the caller must treat as
// a failure rather than guess.

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

type confReal struct {
	Addr   string // as written: IPv4, or IPv6 without brackets
	Port   int
	Weight int
	Text   string // the whole real_server block
}

type confVS struct {
	VIP    string
	Port   int
	Proto  string // UDP or TCP
	Sched  string
	Method string // DR, NAT, TUN
	Reals  []confReal
	Text   string // the whole virtual_server block
}

func (v confVS) key() string { return fmt.Sprintf("%s %s %d", v.Proto, v.VIP, v.Port) }

type confModel struct {
	Global string // everything outside virtual_server blocks, in order
	VS     []confVS
}

var errAmbiguous = errors.New("configuration structure is ambiguous")

// parseConf splits a rendered config into its global part and virtual servers.
func parseConf(text string) (*confModel, error) {
	m := &confModel{}
	var global []string
	depth := 0
	var cur *confVS
	var curLines []string
	var real *confReal
	var realLines []string
	for n, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		isComment := strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!")
		opens, closes := 0, 0
		if !isComment {
			opens, closes = strings.Count(line, "{"), strings.Count(line, "}")
		}
		if depth == 0 && strings.HasPrefix(line, "virtual_server ") {
			f := strings.Fields(strings.TrimSuffix(line, "{"))
			if len(f) != 3 || !strings.HasSuffix(line, "{") {
				return nil, fmt.Errorf("%w: line %d: %q", errAmbiguous, n+1, line)
			}
			port, err := strconv.Atoi(f[2])
			if err != nil {
				return nil, fmt.Errorf("%w: line %d: port %q", errAmbiguous, n+1, f[2])
			}
			cur = &confVS{VIP: f[1], Port: port}
			curLines = []string{raw}
		} else if cur != nil {
			curLines = append(curLines, raw)
			f := strings.Fields(line)
			switch {
			case depth == 1 && len(f) == 2 && f[0] == "lvs_sched":
				cur.Sched = f[1]
			case depth == 1 && len(f) == 2 && f[0] == "lvs_method":
				cur.Method = f[1]
			case depth == 1 && len(f) == 2 && f[0] == "protocol":
				cur.Proto = strings.ToUpper(f[1])
			case depth == 1 && len(f) == 4 && f[0] == "real_server" && f[3] == "{":
				port, err := strconv.Atoi(f[2])
				if err != nil {
					return nil, fmt.Errorf("%w: line %d: real server port %q", errAmbiguous, n+1, f[2])
				}
				real = &confReal{Addr: f[1], Port: port, Weight: -1}
				realLines = []string{raw}
			case real != nil && depth >= 2:
				realLines = append(realLines, raw)
				if len(f) == 2 && f[0] == "weight" && depth == 2 {
					if w, err := strconv.Atoi(f[1]); err == nil {
						real.Weight = w
					}
				}
			}
		} else {
			global = append(global, raw)
		}
		depth += opens - closes
		if depth < 0 {
			return nil, fmt.Errorf("%w: line %d: unbalanced braces", errAmbiguous, n+1)
		}
		if real != nil && depth == 1 && closes > 0 {
			real.Text = strings.Join(realLines, "\n")
			if real.Weight < 0 {
				return nil, fmt.Errorf("%w: real server %s has no weight", errAmbiguous, real.Addr)
			}
			cur.Reals = append(cur.Reals, *real)
			real, realLines = nil, nil
		}
		if cur != nil && depth == 0 {
			cur.Text = strings.Join(curLines, "\n")
			if cur.Proto == "" || cur.Sched == "" || cur.Method == "" {
				return nil, fmt.Errorf("%w: virtual server %s %d lacks protocol, scheduler or method", errAmbiguous, cur.VIP, cur.Port)
			}
			m.VS = append(m.VS, *cur)
			cur, curLines = nil, nil
		}
	}
	if depth != 0 || cur != nil {
		return nil, fmt.Errorf("%w: unbalanced braces at end of file", errAmbiguous)
	}
	m.Global = strings.Join(global, "\n")
	return m, nil
}

// ---- classification ---------------------------------------------------------

type changeKind string

const (
	changeIdentical changeKind = "identical" // byte for byte: no operation
	changeStart     changeKind = "start"     // no active configuration: first start
	changeReload    changeKind = "reload"    // only virtual servers differ
	changeRestart   changeKind = "restart"   // global or VRRP configuration differs
)

// configChange is the classification of a candidate against the active text.
type configChange struct {
	Kind changeKind
	// Detail says why, for the log and the status; for a reload it separates
	// "service" changes (a parameter of an existing virtual or real server) from
	// "membership" changes (a virtual or real server added or removed).
	Detail  string
	Service bool
	Members bool
}

// classify decides how a candidate may be applied. active is nil when there is
// no active file. An error means the change cannot be classified safely and
// must not be applied.
//
// Reload-eligible: only virtual_server blocks differ (scheduler, check
// commands, weights, real servers added or removed, virtual servers added or
// removed). Restart-required: anything outside virtual_server blocks: global
// definitions, the track script, VRRP instances and their addresses, priority,
// authentication, the sync daemon. That list is deliberately conservative:
// keepalived can reload some VRRP changes, but they are what decides VIP
// ownership, so they are never changed under a running director without the
// explicit restart classification.
func classify(active *string, candidate string) (configChange, error) {
	cand, err := parseConf(candidate)
	if err != nil {
		return configChange{}, fmt.Errorf("candidate: %w", err)
	}
	if active == nil {
		return configChange{Kind: changeStart, Detail: "no active configuration"}, nil
	}
	if *active == candidate {
		return configChange{Kind: changeIdentical}, nil
	}
	old, err := parseConf(*active)
	if err != nil {
		return configChange{}, fmt.Errorf("active configuration: %w", err)
	}
	if old.Global != cand.Global {
		return configChange{Kind: changeRestart, Detail: "global or VRRP configuration changed"}, nil
	}
	oldVS := map[string]confVS{}
	for _, v := range old.VS {
		oldVS[v.key()] = v
	}
	newVS := map[string]confVS{}
	for _, v := range cand.VS {
		newVS[v.key()] = v
	}
	ch := configChange{Kind: changeReload}
	var notes []string
	for k, nv := range newVS {
		ov, ok := oldVS[k]
		switch {
		case !ok:
			ch.Members = true
			notes = append(notes, "virtual server added: "+k)
		case ov.Text != nv.Text:
			if realSet(ov) != realSet(nv) {
				ch.Members = true
				notes = append(notes, "real servers changed: "+k)
			} else {
				ch.Service = true
				notes = append(notes, "parameters changed: "+k)
			}
		}
	}
	for k := range oldVS {
		if _, ok := newVS[k]; !ok {
			ch.Members = true
			notes = append(notes, "virtual server removed: "+k)
		}
	}
	if len(notes) == 0 {
		// Same blocks, different order or whitespace: harmless, still a reload.
		ch.Service = true
		notes = append(notes, "virtual server order or formatting changed")
	}
	sortStrings(notes)
	ch.Detail = strings.Join(notes, "; ")
	return ch, nil
}

func realSet(v confVS) string {
	var s []string
	for _, r := range v.Reals {
		s = append(s, r.Addr+":"+strconv.Itoa(r.Port))
	}
	sortStrings(s)
	return strings.Join(s, ",")
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
