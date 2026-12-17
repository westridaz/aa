package unboundadopt

import (
	"context"
	"crypto/md5" //nolint:gosec // dpkg publishes conffile checksums as MD5; used only to compare, never for security
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"adguard-admin/agent/internal/roles/unbound"
)

// R6.3 C4: the configuration lifecycle of an Unbound that AdGuard Admin owns a file of. Two targets, never merged:
//
//	managed: a C2 installation; the agent owns the whole of /etc/unbound/unbound.conf.d/90-adguard-admin.conf.
//	adopted: a C3 adoption at the fragment level; the agent owns only the options already in
//	         /etc/unbound/unbound.conf.d/zz-adguard-admin-adopted.conf, and adding one is an explicit ownership expansion.
//
// An observe-only, released, rolled-back or discovered Unbound is never a target. The request names options and values, never a path
// or a command; the target is decided here from the agent's own records.
const (
	TargetManaged = "managed"
	TargetAdopted = "adopted"
	// ManagedMarker begins the managed file once C4 has edited it (the C2 marker says it is never edited).
	ManagedMarker = "# Managed by adguard-admin-agent (R6.3 C2 installation; configuration lifecycle R6.3 C4)."
)

// Target is the one agent-owned file.
type Target struct {
	Kind string `json:"kind"`
	Path string `json:"path"`
}

// CfgRecord is the durable record of applied configuration revisions (root-only, StateDir/cfg.json).
type CfgRecord struct {
	Schema       int               `json:"schema"`
	Revision     int               `json:"revision"`
	Target       string            `json:"target"`
	FileSHA      string            `json:"file_sha256"`
	Options      map[string]string `json:"options"`
	OperatorHash string            `json:"operator_hash"`
	AppliedAt    string            `json:"applied_at"`
	ApprovedBy   string            `json:"approved_by"`
	PreviewHash  string            `json:"preview_hash"`
	Backup       BackupInfo        `json:"backup"`
	History      []HistoryEntry    `json:"history"`
}

func (e Env) cfgPath() string    { return filepath.Join(e.StateDir, "cfg.json") }
func (e Env) cfgLKGPath() string { return filepath.Join(e.StateDir, "cfg-lkg.conf") }
func (e Env) opsDir() string     { return filepath.Join(e.StateDir, "cfgops") }

func (e Env) loadCfg() (CfgRecord, bool) {
	b, err := os.ReadFile(e.cfgPath())
	if err != nil {
		return CfgRecord{}, false
	}
	var r CfgRecord
	if json.Unmarshal(b, &r) != nil {
		return CfgRecord{}, false
	}
	return r, true
}

func (e Env) saveCfg(r CfgRecord) error {
	r.Schema = 1
	if len(r.History) > 30 {
		r.History = r.History[len(r.History)-30:]
	}
	b, _ := json.MarshalIndent(r, "", "  ")
	return writeAtomic(e.cfgPath(), b, 0o600)
}

func (e Env) cfgHist(r *CfgRecord, action, result, detail string) {
	r.History = append(r.History, HistoryEntry{At: e.now().UTC().Format(time.RFC3339), Action: action, Result: result, Detail: detail})
}

// isManagedText reports whether a managed-file text begins with one of the two markers this agent writes.
func isManagedText(text string) bool {
	return strings.HasPrefix(text, unbound.MarkerPrefix)
}

// cfgTarget decides which file, if any, may be edited. The second result is the plain-words reason when none may.
func (e Env) cfgTarget() (Target, string) {
	if inst, err := unbound.LoadRecord(e.StateDir); err == nil && inst != nil {
		if inst.Phase != unbound.PhaseReady {
			return Target{}, "the installation made by AdGuard Admin is not ready (" + inst.Phase + "); its configuration cannot be changed until it is"
		}
		return Target{Kind: TargetManaged, Path: ManagedFragmentPath}, ""
	}
	rec, err := e.loadRecord()
	if err != nil || rec.State == "" || rec.State == StateReleased || rec.State == StateRecovered {
		return Target{}, "this Unbound is not managed by AdGuard Admin, so its configuration is read-only"
	}
	switch {
	case rec.Level != LevelFragment:
		return Target{}, "this Unbound was adopted at the observe-only level; nothing on the host is managed, so its configuration is read-only"
	case rec.State == StateFragment:
		return Target{Kind: TargetAdopted, Path: FragmentPath}, ""
	default:
		return Target{}, "the adoption is in state " + rec.State + "; resolve it on the Management tab before changing the configuration"
	}
}

// ownedFile reads the target file and checks that it is the agent's own, unchanged since the last recorded write.
func (e Env) ownedFile(t Target) (text string, problem string) {
	b, err := os.ReadFile(e.fs(t.Path))
	if err != nil {
		return "", t.Path + " is missing; the configuration cannot be changed until it is restored or the adoption is rolled back"
	}
	text = string(b)
	want := ""
	switch t.Kind {
	case TargetManaged:
		if !isManagedText(text) {
			return text, t.Path + " does not carry the AdGuard Admin marker and is not touched"
		}
		if inst, _ := unbound.LoadRecord(e.StateDir); inst != nil {
			want = inst.FragmentSHA
		}
	case TargetAdopted:
		if !strings.HasPrefix(text, Marker) {
			return text, t.Path + " does not carry the AdGuard Admin marker and is not touched"
		}
		r, _ := e.loadRecord()
		want = r.FragmentSHA
	}
	if want != "" && sha(b) != want {
		return text, t.Path + " was changed after AdGuard Admin wrote it (drift); it is reported and never repaired. Roll back or release on the Management tab"
	}
	return text, ""
}

var kvLine = regexp.MustCompile(`^(\s*)([a-z][a-z0-9-]*):\s*(.*?)\s*$`)

// targetValues returns the catalog options a target text sets (server clause), as the text written; the last occurrence wins.
func targetValues(text string) map[string]string {
	out := map[string]string{}
	for _, s := range scanSettings("", text) {
		if _, ok := catalogEntry(s.Key); ok {
			out[s.Key] = strings.ToLower(s.Value)
		}
	}
	return out
}

// editText returns the target text with the catalog options set or removed. Every other line, comment and blank line is kept as it was.
// Duplicates of an edited option are collapsed to one line. The first line is replaced when it is the marker the agent itself wrote.
func editText(text string, set map[string]string, unset []string, kind string) string {
	un := map[string]bool{}
	for _, n := range unset {
		un[n] = true
	}
	done := map[string]bool{}
	var out []string
	hasServer := false
	for i, l := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		if i == 0 && kind == TargetManaged && isManagedText(l+"\n") {
			out = append(out, ManagedMarker)
			continue
		}
		code := strings.TrimSpace(stripComment(l))
		if code == "server:" {
			hasServer = true
		}
		if m := kvLine.FindStringSubmatch(stripComment(l)); m != nil && code != "" {
			k := m[2]
			if v, ok := set[k]; ok {
				if !done[k] {
					out = append(out, m[1]+k+": "+v)
					done[k] = true
				}
				continue
			}
			if un[k] {
				continue
			}
		}
		out = append(out, l)
	}
	if !hasServer {
		out = append(out, "server:")
	}
	var add []string
	for k := range set {
		if !done[k] {
			add = append(add, k)
		}
	}
	sort.Strings(add)
	for _, k := range add {
		out = append(out, "    "+k+": "+set[k])
	}
	return strings.Join(out, "\n") + "\n"
}

// ---- where a value comes from ------------------------------------------------------------------------------------------ //

// Sources of an effective value. "default" is claimed only when the whole include tree was read and the option is in none of its files.
const (
	SrcAgent    = "agent_managed"
	SrcOperator = "operator_defined"
	SrcDistro   = "distribution"
	SrcDefault  = "default"
	SrcUnknown  = "unknown"
)

// fileOrigin says whether a file that the agent did not write belongs to a package (unmodified) or to the operator. unknown when the
// package database cannot be asked: the page then says so instead of guessing.
func (e Env) fileOrigin(ctx context.Context, cache map[string]string, path string) string {
	if v, ok := cache[path]; ok {
		return v
	}
	res := SrcUnknown
	out, errb, err := e.R.Run(ctx, "dpkg-query", "-S", path)
	switch {
	case err == nil:
		pkg := strings.TrimSpace(strings.SplitN(strings.TrimSpace(string(out)), ":", 2)[0])
		pkg = strings.TrimSpace(strings.SplitN(pkg, ",", 2)[0])
		res = SrcDistro // owned by a package: shipped as is, unless it is a conffile whose checksum no longer matches
		cf, _, cerr := e.R.Run(ctx, "dpkg-query", "-W", "-f", "${Conffiles}\n", pkg)
		if cerr != nil {
			res = SrcUnknown
			break
		}
		for _, l := range strings.Split(string(cf), "\n") {
			if f := strings.Fields(l); len(f) >= 2 && f[0] == path {
				b, rerr := os.ReadFile(e.fs(path))
				sum := md5.Sum(b) //nolint:gosec
				if rerr != nil || hex.EncodeToString(sum[:]) != f[1] {
					res = SrcOperator
				}
			}
		}
	case strings.Contains(string(errb)+err.Error(), "no path found"):
		res = SrcOperator
	}
	cache[path] = res
	return res
}

// ---- the configuration document ---------------------------------------------------------------------------------------- //

// OptionView is one catalog option as the Configuration page shows it.
type OptionView struct {
	CatalogEntry
	Effective string `json:"effective"`       // unbound-checkconf -o: what the files on disk give
	Runtime   string `json:"runtime"`         // unbound-control get_option, "" when the control channel did not answer
	Desired   string `json:"desired"`         // what the agent-owned file sets, "" when it does not set the option
	Source    string `json:"source"`          // agent_managed | operator_defined | distribution | default | unknown
	Where     string `json:"where,omitempty"` // file:line of the winning setting
	Editable  bool   `json:"editable"`        // false when the host as a whole cannot be edited
	InSync    bool   `json:"in_sync"`         // runtime (when known) equals effective
	Divergent bool   `json:"divergent"`       // runtime differs from the files on disk
	Managed   bool   `json:"managed"`         // the agent-owned file sets it
	Note      string `json:"note,omitempty"`
}

// ConfigView is the document GET /v1/unbound/config returns.
type ConfigView struct {
	Target       string          `json:"target"` // managed | adopted | "" (read-only host)
	TargetPath   string          `json:"target_path"`
	Writable     bool            `json:"writable"`
	Why          string          `json:"why"` // plain words when not writable
	Revision     int             `json:"revision"`
	FileSHA      string          `json:"file_sha256"`
	OperatorHash string          `json:"operator_hash"`
	ObservedHash string          `json:"observed_hash"`
	InSync       bool            `json:"in_sync"`
	Reasons      []string        `json:"reasons"`
	Options      []OptionView    `json:"options"`
	ReadOnly     []ReadOnlyEntry `json:"read_only"`
	Notes        []string        `json:"notes"`
	Operations   []OpRecord      `json:"operations"`
	History      []HistoryEntry  `json:"history"`
	ControlNote  string          `json:"control_note,omitempty"`
}

// runtimeValue asks the running process for one option. "" means it could not be asked (never a guess).
func (e Env) runtimeValue(ctx context.Context, name string) string {
	out, _, err := e.R.Run(ctx, "unbound-control", "get_option", name)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// sameValue compares two renderings of an option value.
func sameValue(name, a, b string) bool {
	a, b = strings.ToLower(strings.TrimSpace(a)), strings.ToLower(strings.TrimSpace(b))
	if a == b {
		return true
	}
	if c, ok := catalogEntry(name); ok {
		ca, ea := looseCanon(c, a)
		cb, eb := looseCanon(c, b)
		return ea == nil && eb == nil && ca == cb
	}
	return false
}

// looseCanon is the catalog's canonical form, also accepting what unbound-checkconf and unbound-control print for a size: a plain byte count.
func looseCanon(c CatalogEntry, v string) (string, error) {
	out, err := c.spec.canon(v)
	if err != nil && c.Kind == "size" && v != "" && strings.Trim(v, "0123456789") == "" {
		return v, nil
	}
	return out, err
}

// Config builds the document. It reads only: files, `unbound-checkconf -o`, `unbound-control get_option`, `dpkg-query`. It repairs nothing.
func (e Env) Config(ctx context.Context) ConfigView {
	v := ConfigView{Reasons: []string{}, Options: []OptionView{}, ReadOnly: ReadOnlyOptions(), Notes: []string{}, Operations: []OpRecord{}, History: []HistoryEntry{}}
	if !e.NoRecover {
		e.RecoverOps(ctx)
	}
	tgt, why := e.cfgTarget()
	v.Target, v.TargetPath, v.Writable, v.Why = tgt.Kind, tgt.Path, why == "", why
	var targetText string
	if v.Writable {
		var problem string
		targetText, problem = e.ownedFile(tgt)
		if problem != "" {
			v.Writable, v.Why = false, problem
		}
	}
	if cr, ok := e.loadCfg(); ok {
		v.Revision, v.History = cr.Revision, cr.History
	}
	if b, err := os.ReadFile(e.fs(tgt.Path)); err == nil && tgt.Path != "" {
		v.FileSHA = sha(b)
	}
	v.OperatorHash, _, _ = e.operatorHash()
	obs := e.discover(ctx)
	v.ObservedHash = obs.DiscoveryHash
	files, issues := e.walk()
	last := map[string]Setting{}
	for _, f := range files {
		for _, s := range scanSettings(f.Path, f.Text) {
			last[s.Key] = s
		}
	}
	if len(issues) > 0 {
		v.Notes = append(v.Notes, issues...)
	}
	own := targetValues(targetText)
	cache := map[string]string{}
	anyRuntime, runtimeOK := false, true
	for _, c := range catalog {
		ov := OptionView{CatalogEntry: c, Editable: v.Writable}
		ov.Effective = e.checkconfValue(ctx, c.Name, MainConfig)
		ov.Runtime = e.runtimeValue(ctx, c.Name)
		ov.Desired = own[c.Name]
		ov.Managed = ov.Desired != ""
		set, found := last[c.Name]
		switch {
		case found && tgt.Path != "" && set.File == tgt.Path:
			ov.Source, ov.Where = SrcAgent, fmt.Sprintf("%s:%d", set.File, set.Line)
		case found:
			ov.Source, ov.Where = e.fileOrigin(ctx, cache, set.File), fmt.Sprintf("%s:%d", set.File, set.Line)
		case len(issues) == 0 && !obs.Truncated:
			ov.Source = SrcDefault
		default:
			ov.Source, ov.Note = SrcUnknown, "the configuration tree could not be read completely, so it is not known whether a file sets this"
		}
		if ov.Runtime != "" {
			anyRuntime = true
			ov.InSync = sameValue(c.Name, ov.Runtime, ov.Effective)
			ov.Divergent = !ov.InSync
			if ov.Divergent {
				runtimeOK = false
			}
		}
		v.Options = append(v.Options, ov)
	}
	if !anyRuntime {
		v.ControlNote = "the running process could not be asked (unbound-control is not available), so runtime values are not shown and nothing is claimed about them"
	}
	// "In sync" needs the file to be what was last written AND the runtime to match, never one of them alone.
	switch {
	case !v.Writable:
	case v.Writable && anyRuntime && runtimeOK:
		v.InSync = true
	case v.Writable && !anyRuntime:
		v.Reasons = append(v.Reasons, "the running process could not be asked, so it is not known that it matches the files")
	default:
		v.Reasons = append(v.Reasons, "the running process has values that differ from the files on disk; a reload applies them")
	}
	if v.Writable {
		if r, err := e.loadRecord(); err == nil && tgt.Kind == TargetAdopted && v.OperatorHash != r.OperatorHash {
			v.Reasons = append(v.Reasons, "the operator's configuration files changed since the adoption")
			v.InSync = false
		}
	}
	v.Operations = e.listOps(10)
	return v
}

// ---- helpers shared by the transaction ---------------------------------------------------------------------------------- //

func mibOf(text string) (int, bool) {
	m := sizeRe.FindStringSubmatch(strings.TrimSpace(text))
	if m == nil {
		return 0, false
	}
	n, _ := strconv.Atoi(m[1])
	switch strings.ToLower(m[2]) {
	case "m":
		return n, true
	case "g":
		return n * 1024, true
	case "k":
		return n / 1024, n%1024 == 0 && n >= 1024
	}
	return 0, false
}

var errNoTarget = errors.New("no editable target")
