package unbounddisc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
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
	// Runtime is set only when the running process was asked (R6.3 OR-1: a control-enable yes host whose only open question was that).
	Runtime *RuntimeEvidence `json:"runtime,omitempty"`
}

// zoneKeys are the options of a forward-zone or stub-zone clause that are understood. Any other option that carries a value inside a clause
// is syntax this proof does not interpret, and makes the evidence incomplete.
var zoneKeys = map[string]string{
	"name": "name", "forward-addr": "addr", "stub-addr": "addr", "forward-host": "host", "stub-host": "host",
	"forward-tls-upstream": "tls", "forward-ssl-upstream": "tls", "stub-tls-upstream": "tls", "stub-ssl-upstream": "tls",
	"forward-first": "", "forward-no-cache": "", "stub-first": "", "stub-no-cache": "", "stub-prime": "",
}

// token is one lexical token of unbound.conf. Unbound reads the file as a stream of tokens, not lines: "forward-zone: name: x" on one
// line, or a value on the line after its keyword, are as valid as the usual layout.
type token struct {
	text   string
	quoted bool
}

func (t token) keyword() bool { return !t.quoted && len(t.text) > 1 && strings.HasSuffix(t.text, ":") }

// tokenize splits the text after comments are dropped. An unterminated quote is reported, never guessed at.
func tokenize(raw string) (toks []token, ok bool) {
	var lines []string
	for _, line := range strings.Split(raw, "\n") {
		lines = append(lines, stripComment(line))
	}
	s := strings.Join(lines, "\n")
	for i := 0; i < len(s); {
		switch c := s[i]; {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '"' || c == '\'':
			j := strings.IndexByte(s[i+1:], c)
			if j < 0 {
				return toks, false
			}
			toks = append(toks, token{text: s[i+1 : i+1+j], quoted: true})
			i += j + 2
		default:
			j := i
			for j < len(s) && !strings.ContainsRune(" \t\n\r", rune(s[j])) {
				if s[j] == '"' || s[j] == '\'' {
					break
				}
				j++
			}
			toks = append(toks, token{text: s[i:j]})
			i = j
		}
	}
	return toks, true
}

func parseZones(file string, raw []byte) (zones []Zone, auth, views int, issues []string) {
	issue := func(f string, a ...any) { issues = append(issues, file+": "+fmt.Sprintf(f, a...)) }
	toks, ok := tokenize(string(raw))
	if !ok {
		issue("an unterminated quote; the file cannot be interpreted")
		return
	}
	var cur *Zone
	flush := func() {
		if cur != nil {
			if cur.Name == "" {
				issue("a %s-zone clause without a name", cur.Kind)
			}
			zones = append(zones, *cur)
			cur = nil
		}
	}
	limited := func(v string, n int, what string) string {
		if len(v) > n {
			issue("%s is longer than %d bytes and cannot be read in full", what, n)
			return v[:n]
		}
		return v
	}
	sawKey := false
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if !t.keyword() {
			if cur == nil && sawKey {
				continue // a server-level option may take several values (access-control: net action, local-zone: name type); none of them is a zone
			}
			issue("text %q is not part of any option", limited(t.text, 40, "text"))
			continue
		}
		sawKey = true
		key := strings.TrimSuffix(t.text, ":")
		val, hasVal := "", false
		if i+1 < len(toks) && !toks[i+1].keyword() {
			val, hasVal = toks[i+1].text, true
			i++
		}
		if lower := strings.ToLower(key); lower != key && (lower == "forward-zone" || lower == "stub-zone") {
			issue("%q is not spelled the way unbound.conf spells it", key)
		}
		switch key {
		case "forward-zone", "stub-zone":
			flush()
			if hasVal {
				issue("%s has a value on its header line", key)
			}
			kind := "forward"
			if key == "stub-zone" {
				kind = "stub"
			}
			cur = &Zone{Kind: kind, File: file, Addrs: []string{}, Hosts: []string{}}
			continue
		case "auth-zone":
			auth++
		case "view":
			views++
		case "control-enable":
			if strings.EqualFold(val, "yes") {
				issue("control-enable is yes: forward zones can be changed at run time through unbound-control and are not visible in any file")
			}
		case "module-config":
			for _, m := range strings.Fields(val) {
				if m == "python" || m == "dynlib" {
					issue("module-config loads %s, which can route queries in ways no file shows", m)
				}
			}
		case "include", "include-toplevel":
			if cur != nil {
				issue("%s inside a zone clause is not interpreted", key)
			}
			continue
		}
		if cur == nil {
			continue
		}
		role, known := zoneKeys[key]
		if !known {
			if hasVal {
				issue("option %q inside a %s-zone clause is not understood", limited(key, 40, "option"), cur.Kind)
				continue
			}
			flush() // a header with no value starts another clause
			continue
		}
		prefix := cur.Kind
		if !strings.HasPrefix(key, prefix) && key != "name" {
			issue("option %q does not belong in a %s-zone clause", key, cur.Kind)
		}
		if role != "" && !hasVal {
			issue("option %q has no value", key)
			continue
		}
		switch role {
		case "name":
			cur.Name = limited(val, 255, "zone name")
		case "addr":
			if len(cur.Addrs) >= maxValues {
				issue("zone %q lists more than %d addresses; the rest were not read", cur.Name, maxValues)
				continue
			}
			cur.Addrs = append(cur.Addrs, limited(val, 200, "an address"))
		case "host":
			if len(cur.Hosts) >= maxValues {
				issue("zone %q lists more than %d host names; the rest were not read", cur.Name, maxValues)
				continue
			}
			cur.Hosts = append(cur.Hosts, limited(val, 255, "a host name"))
		case "tls":
			cur.TLS = strings.EqualFold(val, "yes")
		}
	}
	flush()
	return zones, auth, views, issues
}

// Zones reads the configuration of the default main file and every file it includes (bounded, inside /etc/unbound only) and says what
// the running Unbound can be expected to be doing with it. Evidence is complete only when every file was read, every clause was understood,
// no list was cut short and nothing changed on disk after the running process started.
func Zones(ctx context.Context, env Env) ZoneEvidence {
	ev := ZoneEvidence{Issues: []string{}, Zones: []Zone{}}
	var texts []string
	c := readConfigWith(ctx, env, func(path string, raw []byte) {
		z, a, v, is := parseZones(path, raw)
		ev.Zones = append(ev.Zones, z...)
		ev.AuthZones += a
		ev.Views += v
		ev.Issues = append(ev.Issues, is...)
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
	ev.Issues = append(ev.Issues, runtimeIssues(ctx, env, c)...)
	// R6.3 OR-1: when the ONLY thing that keeps the evidence incomplete is that remote control is on, ask the running process (read-only) and
	// accept the files as the whole truth only if it holds exactly what they declare. Any other issue keeps the refusal untouched, and a failed
	// or doubtful check leaves every issue in place.
	var ctl, other []string
	for _, is := range ev.Issues {
		if strings.Contains(is, ctlIssueMarker) {
			ctl = append(ctl, is)
		} else {
			other = append(other, is)
		}
	}
	if len(ctl) > 0 && len(other) == 0 && ev.Valid && len(texts) == len(hashes) && len(hashes) > 0 && ev.AuthZones == 0 && ev.Views == 0 {
		rt := verifyRuntime(ctx, env, c, ev.Zones)
		ev.Runtime = &rt
		if rt.Verified {
			ev.Issues = ev.Issues[:0]
			// the hash binds the runtime set too: a change between the preview and the apply makes the proof differ
			ev.ConfigHash = sha256hex(ev.ConfigHash + "\nruntime " + rt.SetSHA256)
		}
	}
	if len(ev.Issues) > maxIssues {
		ev.Issues = append(ev.Issues[:maxIssues], "further issues were left out")
	}
	ev.Complete = ev.Valid && len(ev.Issues) == 0 && len(texts) == len(hashes) && len(hashes) > 0
	sort.SliceStable(ev.Zones, func(i, j int) bool { return ev.Zones[i].File+ev.Zones[i].Name < ev.Zones[j].File+ev.Zones[j].Name })
	return ev
}

// runtimeIssues compares what is on disk with what the running process can have loaded. A managed Unbound has its control channel off, so
// the active forward zones cannot be asked for. What can be known is when the process started: a configuration file, or an include
// directory, that changed after that may not be what is running, and the evidence is refused until Unbound is restarted. A reload
// that picked the change up is indistinguishable from none, so it is refused too. Resolution is one second.
func runtimeIssues(ctx context.Context, env Env, c Config) []string {
	out, _, err := env.Run.Run(ctx, "systemctl", "show", "unbound", "--timestamp=unix", "-p", "ActiveState", "-p", "MainPID", "-p", "ExecMainStartTimestamp")
	props := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			props[k] = v
		}
	}
	pid, _ := strconv.Atoi(props["MainPID"])
	started, perr := strconv.ParseInt(strings.TrimPrefix(props["ExecMainStartTimestamp"], "@"), 10, 64)
	if err != nil || props["ActiveState"] != "active" || pid <= 0 || perr != nil || started <= 0 || !strings.HasPrefix(props["ExecMainStartTimestamp"], "@") {
		return []string{"the time the running Unbound started could not be read, so what it loaded cannot be compared with the files"}
	}
	var is []string
	for _, f := range c.Files {
		if f.SHA256 != "" && f.changed > started {
			is = append(is, f.Path+": changed after the running Unbound started; restart it so the running configuration is the one on disk")
		}
	}
	dirs := make([]string, 0, len(c.dirChanged))
	for d := range c.dirChanged {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	for _, d := range dirs {
		if c.dirChanged[d] > started {
			is = append(is, d+": files were added or removed after the running Unbound started; restart it so the running configuration is the one on disk")
		}
	}
	return is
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
