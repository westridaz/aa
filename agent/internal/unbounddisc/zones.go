package unbounddisc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

// R6.3 C5-R1: the forwarding evidence the manager needs before it points AdGuard Home at this Unbound. It answers one question from the
// configuration files that are actually read: does any forward-zone or stub-zone send queries to an address, so that a loop back to AdGuard
// Home is possible? It reads files and runs the same fixed unbound-checkconf validation as discovery. It changes nothing and takes no input.

// Zone is one forward-zone or stub-zone clause.
type Zone struct {
	Kind  string   `json:"kind"` // forward | stub
	Name  string   `json:"name"`
	File  string   `json:"file"`
	Addrs []string `json:"addrs"`
	Hosts []string `json:"hosts"`
	TLS   bool     `json:"tls,omitempty"`
}

// ZoneEvidence is complete only when every file of the include graph was read and the configuration validates. Anything less is reported as
// not complete, and the manager treats incomplete evidence as no evidence.
type ZoneEvidence struct {
	Complete   bool     `json:"complete"`
	Issues     []string `json:"issues"`
	Valid      bool     `json:"config_valid"`
	Files      int      `json:"files"`
	ConfigHash string   `json:"config_sha256"` // over the sorted file hashes, so a change between two proofs is visible
	Zones      []Zone   `json:"zones"`
	AuthZones  int      `json:"auth_zones"` // auth-zone clauses can fetch and serve zone data; counted, never interpreted
	Views      int      `json:"views"`      // views and access-control-views can route a client to other data
}

var zoneHeaders = map[string]string{"forward-zone:": "forward", "stub-zone:": "stub"}

// clauseHeaders end a zone clause. The list is every clause keyword of unbound.conf; an unknown "word:" line at column 0 also ends one.
func isClauseHeader(l string) bool {
	return strings.HasSuffix(l, ":") && !strings.ContainsAny(l, " \t")
}

func parseZones(file string, raw []byte) (zones []Zone, auth, views int) {
	var cur *Zone
	flush := func() {
		if cur != nil {
			zones = append(zones, *cur)
			cur = nil
		}
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = stripComment(line)
		l := strings.TrimSpace(line)
		if l == "" {
			continue
		}
		if isClauseHeader(l) {
			flush()
			if kind, ok := zoneHeaders[l]; ok {
				cur = &Zone{Kind: kind, File: file, Addrs: []string{}, Hosts: []string{}}
			}
			switch l {
			case "auth-zone:":
				auth++
			case "view:":
				views++
			}
			continue
		}
		if cur == nil {
			continue
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch strings.TrimSpace(k) {
		case "name":
			cur.Name = bound(v, 255)
		case "forward-addr", "stub-addr":
			if len(cur.Addrs) < maxValues {
				cur.Addrs = append(cur.Addrs, bound(v, 200))
			}
		case "forward-host", "stub-host":
			if len(cur.Hosts) < maxValues {
				cur.Hosts = append(cur.Hosts, bound(v, 255))
			}
		case "forward-tls-upstream", "stub-tls-upstream":
			cur.TLS = strings.EqualFold(v, "yes")
		}
	}
	flush()
	return zones, auth, views
}

// Zones reads the configuration of the default main file and every file it includes (bounded, inside /etc/unbound only).
func Zones(ctx context.Context, env Env) ZoneEvidence {
	ev := ZoneEvidence{Issues: []string{}, Zones: []Zone{}}
	var texts []string
	c := readConfigWith(ctx, env, func(path string, raw []byte) {
		z, a, v := parseZones(path, raw)
		ev.Zones = append(ev.Zones, z...)
		ev.AuthZones += a
		ev.Views += v
		texts = append(texts, path)
	}, true)
	ev.Valid = c.Validation.Ran && c.Validation.Valid
	ev.Files = len(c.Files)
	ev.Issues = append(ev.Issues, c.IncludeIssues...)
	ev.Issues = append(ev.Issues, c.Validation.Errors...)
	hashes := make([]string, 0, len(c.Files))
	for _, f := range c.Files {
		// A file that is listed but was not read (missing, unreadable, too large, outside the tree, key material) means a forward-zone
		// could be in it. Only a plain, read file counts as seen.
		if f.SHA256 == "" {
			ev.Issues = append(ev.Issues, f.Path+": not read ("+f.Note+")")
			continue
		}
		hashes = append(hashes, f.Path+" "+f.SHA256)
	}
	sort.Strings(hashes)
	ev.ConfigHash = sha256hex(strings.Join(hashes, "\n"))
	ev.Complete = ev.Valid && len(ev.Issues) == 0 && len(texts) == len(hashes) && len(hashes) > 0
	sort.SliceStable(ev.Zones, func(i, j int) bool { return ev.Zones[i].File+ev.Zones[i].Name < ev.Zones[j].File+ev.Zones[j].Name })
	return ev
}

func sha256hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// stripComment drops a comment: a "#" at the start of the line or after white space. A "#" inside a word is part of the value (the
// authentication name of "forward-addr: 10.0.0.1@853#dns.example"), and quoted text is left alone.
func stripComment(line string) string {
	inQuote := false
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case c == '"':
			inQuote = !inQuote
		case c == '#' && !inQuote && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t'):
			return line[:i]
		}
	}
	return line
}
