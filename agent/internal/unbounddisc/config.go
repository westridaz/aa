package unbounddisc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	treeRoot       = "/etc/unbound"
	maxIncludeDeep = 4
	maxFiles       = 64
	maxFileBytes   = 256 << 10
	maxValues      = 64
	maxIssues      = 20
)

// readConfig follows the include graph from the main file (bounded, inside /etc/unbound only), hashes the configuration files it
// finds, validates the whole with unbound-checkconf and reads the allow-listed effective options. No file content is kept.
func readConfig(ctx context.Context, env Env) Config { return readConfigWith(ctx, env, nil, false) }

// readConfigWith is readConfig with two additions used only by the upstream proof (R6.3 C5-R1): onText receives the text of every file
// that was read (never a file with key material), and light skips the per-option effective-value queries. Both leave discovery as it was.
func readConfigWith(ctx context.Context, env Env, onText func(path string, raw []byte), light bool) Config {
	c := Config{Files: []File{}, Effective: map[string][]string{}, Validation: Validation{Errors: []string{}}, IncludeIssues: []string{}}
	seen := map[string]bool{}
	var walk func(path, kind string, depth int)
	issue := func(s string) {
		if len(c.IncludeIssues) < maxIssues {
			c.IncludeIssues = append(c.IncludeIssues, bound(s, 200))
		}
	}
	walk = func(path, kind string, depth int) {
		if seen[path] || len(c.Files) >= maxFiles {
			if len(c.Files) >= maxFiles {
				issue("file limit reached; further includes were not listed")
			}
			return
		}
		seen[path] = true
		f := File{Path: path, Kind: kind}
		li, err := os.Lstat(env.fs(path))
		if err != nil {
			f.Note = "missing"
			c.Files = append(c.Files, f)
			return
		}
		f.Symlink = li.Mode()&os.ModeSymlink != 0
		real := env.fs(path)
		if f.Symlink {
			target, err := filepath.EvalSymlinks(env.fs(path))
			if err != nil {
				f.Note = "broken_symlink"
				c.Files = append(c.Files, f)
				return
			}
			if !within(target, env.fs(treeRoot)) {
				f.Note = "symlink_outside_tree_not_read"
				issue(path + ": symlink leaves " + treeRoot + " and was not read")
				c.Files = append(c.Files, f)
				return
			}
			real = target
			f.Followed = true
		}
		st, err := os.Stat(real)
		if err != nil || !st.Mode().IsRegular() {
			f.Note = "not_a_regular_file"
			c.Files = append(c.Files, f)
			return
		}
		f.Mode, f.Size = modeString(st.Mode()), st.Size()
		f.changed = changedAt(st)
		fillOwner(&f, st)
		if st.Size() > maxFileBytes {
			f.Note = "too_large_not_read"
			c.Files = append(c.Files, f)
			return
		}
		raw, err := os.ReadFile(real)
		if err != nil {
			f.Note = "unreadable"
			c.Files = append(c.Files, f)
			return
		}
		if containsKeyMaterial(raw) {
			// Never hashed, parsed or reported: only that it is there.
			f.Note = "contains_key_material_ignored"
			c.Files = append(c.Files, f)
			return
		}
		sum := sha256.Sum256(raw)
		f.SHA256 = hex.EncodeToString(sum[:])
		if onText != nil {
			onText(path, raw)
		}
		c.Files = append(c.Files, f)
		if depth >= maxIncludeDeep {
			issue(path + ": include depth limit reached")
			return
		}
		for _, pat := range includePatterns(string(raw)) {
			if !strings.HasPrefix(pat, "/") {
				issue(path + ": relative include not followed")
				continue
			}
			matches, err := filepath.Glob(env.fs(pat))
			if err != nil {
				issue(path + ": include pattern is not valid")
				continue
			}
			sort.Strings(matches)
			c.noteDir(filepath.Dir(env.fs(pat)), env)
			for _, m := range matches {
				c.noteDir(filepath.Dir(m), env)
				rel := m
				if env.Root != "" && env.Root != "/" {
					rel = strings.TrimPrefix(m, filepath.Clean(env.Root))
				}
				if !within(m, env.fs(treeRoot)) {
					issue(rel + ": include outside " + treeRoot + " was not read")
					continue
				}
				walk(rel, "include", depth+1)
			}
			if len(matches) == 0 && !strings.ContainsAny(pat, "*?[") {
				issue(pat + ": include target does not exist")
			}
		}
	}
	if _, err := os.Lstat(env.fs(MainConfig)); err != nil {
		c.Validation.Errors = append(c.Validation.Errors, "main configuration file not found")
		return c
	}
	walk(MainConfig, "main", 0)

	// Validation: exit status is the fact; a few sanitized error lines explain a failure.
	out, errb, err := env.Run.Run(ctx, "unbound-checkconf", MainConfig)
	if err != nil && out == "" && errb == "" && isMissing(err) {
		c.Validation.Errors = append(c.Validation.Errors, "unbound-checkconf is not available")
	} else {
		c.Validation.Ran = true
		c.Validation.Valid = err == nil
		if err != nil {
			for _, l := range strings.Split(out+"\n"+errb, "\n") {
				l = strings.TrimSpace(l)
				if l != "" && (strings.Contains(l, "error") || strings.Contains(l, "fatal")) && len(c.Validation.Errors) < 5 {
					c.Validation.Errors = append(c.Validation.Errors, scrub(l))
				}
			}
			if len(c.Validation.Errors) == 0 {
				c.Validation.Errors = append(c.Validation.Errors, "configuration did not validate")
			}
		}
	}
	for _, opt := range Options {
		if light {
			break
		}
		if ctx.Err() != nil {
			break
		}
		out, _, err := env.Run.Run(ctx, "unbound-checkconf", "-o", opt, MainConfig)
		if err != nil {
			continue
		}
		var vals []string
		for _, l := range strings.Split(out, "\n") {
			l = strings.TrimSpace(l)
			if l == "" || len(vals) >= maxValues {
				continue
			}
			vals = append(vals, bound(strings.Trim(l, `"`), 200))
		}
		if len(vals) > 0 {
			c.Effective[opt] = vals
		}
	}
	return c
}

// changedAt is the later of a file's modification and status-change time, in unix seconds. A status change catches an edit that kept the
// old modification time (cp -p, rsync -t, touch -d).
func changedAt(st os.FileInfo) int64 {
	t := st.ModTime().Unix()
	if s, ok := sysOf(st); ok {
		if c := int64(s.Ctim.Sec); c > t {
			t = c
		}
	}
	return t
}

// noteDir records when a directory that an include pattern reads from last changed: a file added to or removed from it is not in any hash.
func (c *Config) noteDir(dir string, env Env) {
	if strings.ContainsAny(dir, "*?[") {
		return
	}
	st, err := os.Stat(dir)
	if err != nil {
		return
	}
	if c.dirChanged == nil {
		c.dirChanged = map[string]int64{}
	}
	rel := dir
	if env.Root != "" && env.Root != "/" {
		rel = strings.TrimPrefix(dir, filepath.Clean(env.Root))
	}
	c.dirChanged[rel] = changedAt(st)
}

func isMissing(err error) bool {
	return err != nil && (os.IsNotExist(err) || strings.Contains(err.Error(), "not found") || strings.Contains(err.Error(), "executable file"))
}

// scrub keeps an error line short and drops quoted values, which could be anything the operator typed.
func scrub(l string) string {
	if i := strings.Index(l, "'"); i >= 0 {
		l = l[:i] + "'...'"
	}
	return bound(l, 200)
}

func within(path, root string) bool {
	p, r := filepath.Clean(path), filepath.Clean(root)
	return p == r || strings.HasPrefix(p, r+string(filepath.Separator))
}

// includePatterns returns the include and include-toplevel values of a configuration text, quotes removed.
func includePatterns(text string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		if i := strings.Index(l, "#"); i >= 0 {
			l = l[:i]
		}
		l = strings.TrimSpace(l)
		for _, k := range []string{"include-toplevel:", "include:"} {
			if strings.HasPrefix(l, k) {
				v := strings.Trim(strings.TrimSpace(strings.TrimPrefix(l, k)), `"'`)
				if v != "" && len(out) < 32 {
					out = append(out, v)
				}
				break
			}
		}
	}
	return out
}

func containsKeyMaterial(b []byte) bool {
	s := string(b)
	return strings.Contains(s, "PRIVATE KEY-----")
}

func fillOwner(f *File, st os.FileInfo) {
	if sys, ok := sysOf(st); ok {
		f.Owner, f.Group = ownerName(sys.Uid), groupName(sys.Gid)
	}
}

// ---- typed settings ---------------------------------------------------------- //

func first(c Config, opt string) string {
	if v := c.Effective[opt]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func atoi(s string, def int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		return n
	}
	return def
}

func atoi64(s string) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return n
}

// Binding is one configured listening address.
type Binding struct {
	Address string
	Port    int
	TLS     bool
}

func deriveSettings(env Env, c Config) Settings {
	s := Settings{PlainPorts: []int{}, TLSPorts: []int{}, ConfiguredBindings: []string{}}
	plain := atoi(first(c, "port"), 53)
	tlsPort := atoi(first(c, "tls-port"), 853)
	for _, b := range Bindings(c) {
		label := "plain"
		if b.TLS {
			label = "tls"
			s.TLSPorts = appendUnique(s.TLSPorts, b.Port)
		} else {
			s.PlainPorts = appendUnique(s.PlainPorts, b.Port)
		}
		s.ConfiguredBindings = append(s.ConfiguredBindings, b.Address+"@"+strconv.Itoa(b.Port)+"/"+label)
	}
	sort.Ints(s.PlainPorts)
	sort.Ints(s.TLSPorts)
	_ = plain
	_ = tlsPort
	s.Threads = atoi(first(c, "num-threads"), 1)
	s.MsgCacheBytes, s.RRsetCacheBytes = atoi64(first(c, "msg-cache-size")), atoi64(first(c, "rrset-cache-size"))
	s.Prefetch, s.PrefetchKey = first(c, "prefetch"), first(c, "prefetch-key")
	s.ServeExpired, s.QnameMinimisation = first(c, "serve-expired"), first(c, "qname-minimisation")
	s.ReusePort, s.RunsAsUser, s.Chroot, s.QueryLogging = first(c, "so-reuseport"), first(c, "username"), first(c, "chroot"), first(c, "log-queries")
	s.CacheMinTTL, s.CacheMaxTTL = first(c, "cache-min-ttl"), first(c, "cache-max-ttl")
	s.DNSSEC.AutoTrustAnchor = pathFact(env, first(c, "auto-trust-anchor-file"))
	s.DNSSEC.TrustAnchorFile = first(c, "trust-anchor-file")
	s.DNSSEC.RootHints = pathFact(env, first(c, "root-hints"))
	if s.DNSSEC.AutoTrustAnchor.Exists {
		// The trust-anchor file is Unbound's own RFC 5011 state: report whether the daemon may keep it up to date, never its content.
		s.DNSSEC.AutoTrustAnchor.Writable = writableByUnbound(env, s.DNSSEC.AutoTrustAnchor.Path)
	}
	return s
}

func writableByUnbound(env Env, p string) bool {
	st, err := os.Stat(env.fs(p))
	if err != nil {
		return false
	}
	if sys, ok := sysOf(st); ok {
		return usableBy(sys, st.Mode(), "unbound", false)
	}
	return false
}

func appendUnique(l []int, n int) []int {
	for _, x := range l {
		if x == n {
			return l
		}
	}
	return append(l, n)
}

// Bindings are the configured listening addresses from the effective interface list. With no interface configured Unbound listens
// on the loopback addresses of the plain port, which is what is reported.
func Bindings(c Config) []Binding {
	plain := atoi(first(c, "port"), 53)
	tlsPort := atoi(first(c, "tls-port"), 853)
	hasTLS := first(c, "tls-service-pem") != ""
	var out []Binding
	ifaces := c.Effective["interface"]
	if len(ifaces) == 0 {
		return []Binding{{"127.0.0.1", plain, false}, {"::1", plain, false}}
	}
	for _, v := range ifaces {
		addr, port := v, plain
		if i := strings.LastIndex(v, "@"); i >= 0 {
			addr = v[:i]
			port = atoi(v[i+1:], plain)
		}
		out = append(out, Binding{Address: addr, Port: port, TLS: hasTLS && port == tlsPort})
	}
	return out
}
