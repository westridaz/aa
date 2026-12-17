package unboundadopt

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Setting is one `key: value` line inside a server: clause of an operator file.
type Setting struct {
	File  string `json:"file"`
	Line  int    `json:"line"`
	Key   string `json:"key"`
	Value string `json:"value"`
}

var clauseRe = regexp.MustCompile(`^([a-z][a-z0-9-]*):\s*$`)
var kvRe = regexp.MustCompile(`^([a-z][a-z0-9-]*):\s*(.*)$`)

func stripComment(l string) string {
	inq := byte(0)
	for i := 0; i < len(l); i++ {
		c := l[i]
		switch {
		case inq != 0:
			if c == inq {
				inq = 0
			}
		case c == '"' || c == '\'':
			inq = c
		case c == '#':
			return l[:i]
		}
	}
	return l
}

// scanSettings returns the server-clause settings of one configuration text.
func scanSettings(file string, text string) []Setting {
	var out []Setting
	clause := "server"
	for i, raw := range strings.Split(text, "\n") {
		l := strings.TrimSpace(stripComment(raw))
		if l == "" {
			continue
		}
		if m := clauseRe.FindStringSubmatch(l); m != nil {
			clause = m[1]
			continue
		}
		m := kvRe.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		if m[1] == "include" || m[1] == "include-toplevel" {
			continue
		}
		if clause == "server" {
			out = append(out, Setting{File: file, Line: i + 1, Key: m[1], Value: strings.Trim(strings.TrimSpace(m[2]), `"'`)})
		} else if m[1] == "name" || strings.HasSuffix(m[1], "-zone") {
			continue
		}
	}
	return out
}

// includePatterns returns the include and include-toplevel values of a configuration text, quotes removed.
func includePatterns(text string) []string {
	var out []string
	for _, raw := range strings.Split(text, "\n") {
		l := strings.TrimSpace(stripComment(raw))
		for _, k := range []string{"include-toplevel:", "include:"} {
			if strings.HasPrefix(l, k) {
				if v := strings.Trim(strings.TrimSpace(strings.TrimPrefix(l, k)), `"'`); v != "" && len(out) < 32 {
					out = append(out, v)
				}
				break
			}
		}
	}
	return out
}

const (
	maxFiles   = 200
	maxFileLen = 1 << 20
	maxDepth   = 8
)

// ConfigFile is one configuration file reached from the main file, in the order Unbound reads them.
type ConfigFile struct {
	Path string
	Text string
}

// walk follows the include graph from the main file inside the tree only, in reading order. A pattern that is not absolute, leaves the
// tree or is a symlink out of it is reported, never followed.
func (e Env) walk() (files []ConfigFile, issues []string) {
	seen := map[string]bool{}
	var visit func(path string, depth int)
	visit = func(path string, depth int) {
		if seen[path] || len(files) >= maxFiles || depth > maxDepth {
			return
		}
		seen[path] = true
		real := e.fs(path)
		fi, err := os.Lstat(real)
		if err != nil {
			issues = append(issues, path+": missing")
			return
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			t, err := filepath.EvalSymlinks(real)
			if err != nil || !within(t, e.fs(TreeDir)) {
				issues = append(issues, path+": a symlink that leaves "+TreeDir+" is not followed")
				return
			}
		}
		b, err := os.ReadFile(real)
		if err != nil || len(b) > maxFileLen {
			issues = append(issues, path+": unreadable or too large")
			return
		}
		files = append(files, ConfigFile{Path: path, Text: string(b)})
		for _, p := range includePatterns(string(b)) {
			if !filepath.IsAbs(p) || !within(filepath.Clean(p), TreeDir) {
				issues = append(issues, path+": include "+p+" is not an absolute path inside "+TreeDir+" and is not followed")
				continue
			}
			matches, _ := filepath.Glob(e.fs(p))
			sort.Strings(matches)
			for _, m := range matches {
				visit(e.unfs(m), depth+1)
			}
		}
	}
	visit(MainConfig, 0)
	return
}

func within(path, root string) bool {
	p, r := filepath.Clean(path), filepath.Clean(root)
	return p == r || strings.HasPrefix(p, r+string(filepath.Separator))
}

// includedBy reports whether any file's include pattern matches the fragment path, and which.
func includedBy(files []ConfigFile) []string {
	var by []string
	for _, f := range files {
		for _, p := range includePatterns(f.Text) {
			if ok, _ := filepath.Match(p, FragmentPath); ok {
				by = append(by, f.Path)
				break
			}
		}
	}
	return by
}

// Duplicate is an option set more than once across the operator's files.
type Duplicate struct {
	Option string   `json:"option"`
	Kind   string   `json:"kind"` // accumulates | last_wins
	Where  []string `json:"where"`
}

func duplicates(all []Setting) []Duplicate {
	by := map[string][]Setting{}
	for _, s := range all {
		by[s.Key] = append(by[s.Key], s)
	}
	var out []Duplicate
	for k, l := range by {
		if len(l) < 2 {
			continue
		}
		kind := "last_wins"
		if multiValued[k] {
			kind = "accumulates"
		} else {
			same := true
			for _, s := range l {
				if s.Value != l[0].Value {
					same = false
				}
			}
			if same {
				continue
			}
		}
		d := Duplicate{Option: k, Kind: kind}
		for _, s := range l {
			d.Where = append(d.Where, s.File+":"+itoa(s.Line)+" = "+s.Value)
		}
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Option < out[j].Option })
	return out
}

func itoa(n int) string { return strings.TrimSpace(strings.Join([]string{fmtInt(n)}, "")) }

func fmtInt(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}
