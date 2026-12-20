package unboundadopt

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"adguard-admin/agent/internal/unbounddisc"
)

// Request is what an operator asks for. Nothing here names a path or a command.
type Request struct {
	Level          string            `json:"level"`
	Options        map[string]string `json:"options"`
	Override       map[string]bool   `json:"override"`
	ObservedHash   string            `json:"observed_hash"`
	PreviewHash    string            `json:"preview_hash"`
	ApprovedBy     string            `json:"approved_by"`
	RemoveFragment bool              `json:"remove_fragment"`
	// AttemptID names ONE approval attempt (chosen by the manager). It is stored in the terminal record, so that after a lost response the manager
	// can tell the outcome of THIS attempt from an older record that carries the same preview hash.
	AttemptID string `json:"attempt_id,omitempty"`
}

// OptionPlan is one requested option, with what the host has now.
type OptionPlan struct {
	Name      string `json:"name"`
	Requested string `json:"requested"`
	Current   string `json:"current"`
	// Status: new (written), same (already so, omitted), override (operator value is replaced by the fragment, approved),
	// conflict (operator value differs, not approved: blocks), refused (not allowed or overridden later: blocks).
	Status string `json:"status"`
	Where  string `json:"where,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// Untouched is an operator file the adoption does not change, with the hash that must still match at apply time.
type Untouched struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Preview is the exact change, before any change.
type Preview struct {
	Level          string       `json:"level"`
	State          string       `json:"state"`
	ObservedHash   string       `json:"observed_hash"`
	OperatorHash   string       `json:"operator_hash"`
	PreviewHash    string       `json:"preview_hash"`
	Refusals       []string     `json:"refusals"`
	Options        []OptionPlan `json:"options"`
	Fragment       string       `json:"fragment"`
	FragmentPath   string       `json:"fragment_path"`
	FragmentSHA256 string       `json:"fragment_sha256"`
	Duplicates     []Duplicate  `json:"duplicates"`
	Untouched      []Untouched  `json:"untouched"`
	IncludedBy     []string     `json:"included_by"`
	NeedsRestart   bool         `json:"needs_restart"`
	WillReload     bool         `json:"will_reload"`
	Allowed        []string     `json:"allowed_options"`
	Notes          []string     `json:"notes"`
}

type planned struct {
	pv  Preview
	obs unbounddisc.Observation
}

func renderFragment(opts []OptionPlan) string {
	var b strings.Builder
	b.WriteString(Marker + "\n")
	b.WriteString("# Operator files are not changed. Delete this file, or release the adoption, to stop managing these options.\n")
	b.WriteString("server:\n")
	for _, o := range opts {
		if o.Status == "new" || o.Status == "override" {
			b.WriteString("    " + o.Name + ": " + o.Requested + "\n")
		}
	}
	return b.String()
}

func (e Env) checkconfValue(ctx context.Context, opt, path string) string {
	out, _, err := e.R.Run(ctx, "unbound-checkconf", "-o", opt, path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func rewriteIncludes(text, stageRoot string) string {
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		t := strings.TrimSpace(stripComment(l))
		if strings.HasPrefix(t, "include:") || strings.HasPrefix(t, "include-toplevel:") {
			lines[i] = strings.ReplaceAll(l, TreeDir, filepath.Join(stageRoot, TreeDir))
		}
	}
	return strings.Join(lines, "\n")
}

// plan builds the preview. It writes nothing outside a private, throw-away stage directory under StateDir.
func (e Env) plan(ctx context.Context, req Request) (planned, error) {
	pv := Preview{Level: req.Level, FragmentPath: FragmentPath, Allowed: AllowedNames(), Refusals: []string{}, Options: []OptionPlan{},
		Duplicates: []Duplicate{}, Untouched: []Untouched{}, IncludedBy: []string{}, Notes: []string{}}
	refuse := func(s string) { pv.Refusals = append(pv.Refusals, s) }
	if req.Level != LevelObserve && req.Level != LevelFragment {
		return planned{pv: pv}, fmt.Errorf("%w: level must be %q or %q", ErrRefused, LevelObserve, LevelFragment)
	}
	obs := e.discover(ctx)
	pv.State, pv.ObservedHash = obs.State, obs.DiscoveryHash
	if e.IsLoadBalancer != nil && e.IsLoadBalancer() {
		refuse("this host is a load balancer; an existing Unbound is not adopted on a load balancer")
	}
	if obs.State != "discovered_unmanaged" {
		refuse("the installation is " + obs.State + ", not an existing unmanaged Unbound (" + obs.StateReason + ")")
	}
	if !obs.Config.Validation.Valid {
		refuse("the current configuration does not validate; adoption never builds on a broken configuration")
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "install.json")); err == nil {
		refuse("this host has a managed (installed by AdGuard Admin) record; adoption is for existing installations only")
	}
	if _, err := os.Stat(e.fs(ManagedFragmentPath)); err == nil {
		refuse(ManagedFragmentPath + " exists; this Unbound is already managed")
	}
	hasFragment := false
	if b, err := os.ReadFile(e.fs(FragmentPath)); err == nil {
		hasFragment = true
		if !strings.HasPrefix(string(b), Marker) {
			refuse(FragmentPath + " exists and was not written by AdGuard Admin; it is never overwritten")
		} else if r, _ := e.loadRecord(); r.State == "" || r.State == StateReleased {
			refuse(FragmentPath + " is left from an earlier adoption; remove it or restore it first")
		} else {
			refuse("this installation is already adopted; release or roll back first")
		}
	}
	opHash, files, issues := e.operatorHash()
	pv.OperatorHash = opHash
	if len(issues) > 0 {
		pv.Notes = append(pv.Notes, issues...)
	}
	var all []Setting
	for _, f := range files {
		if f.Path == FragmentPath {
			continue
		}
		all = append(all, scanSettings(f.Path, f.Text)...)
		pv.Untouched = append(pv.Untouched, Untouched{Path: f.Path, SHA256: sha([]byte(f.Text))})
	}
	sort.Slice(pv.Untouched, func(i, j int) bool { return pv.Untouched[i].Path < pv.Untouched[j].Path })
	pv.Duplicates = duplicates(all)
	if pv.Duplicates == nil {
		pv.Duplicates = []Duplicate{}
	}
	pv.IncludedBy = includedBy(files)
	pv.WillReload = req.Level == LevelFragment

	if req.Level == LevelObserve {
		if len(req.Options) > 0 {
			refuse("an observe-only adoption writes nothing, so it takes no options")
		}
		pv.Notes = append(pv.Notes, "Observe only: the host is not changed. The observation is recorded and later changes to the operator's files are reported.")
	} else {
		e.planOptions(ctx, req, &pv, all, files, hasFragment)
	}
	pv.PreviewHash = canonJSON(struct {
		L, O, P, F string
		Opts       []OptionPlan
		Ref        []string
	}{pv.Level, pv.ObservedHash, pv.OperatorHash, pv.FragmentSHA256, pv.Options, pv.Refusals})
	return planned{pv: pv, obs: obs}, nil
}

func (e Env) planOptions(ctx context.Context, req Request, pv *Preview, all []Setting, files []ConfigFile, hasFragment bool) {
	refuse := func(s string) { pv.Refusals = append(pv.Refusals, s) }
	if len(req.Options) == 0 {
		refuse("choose at least one option, or adopt at the observe level")
		return
	}
	if len(pv.IncludedBy) == 0 {
		refuse("no include line of the operator's configuration reads " + FragmentPath + "; the fragment would have no effect")
	}
	names, canonVal, text, problems := normalizeOptions(req.Options)
	last := map[string]Setting{}
	for _, s := range all {
		last[s.Key] = s
	}
	for _, n := range names {
		op := OptionPlan{Name: n, Requested: text[n]}
		if p, bad := problems[n]; bad {
			op.Status, op.Reason = "refused", p
			pv.Options = append(pv.Options, op)
			refuse(n + ": " + p)
			continue
		}
		op.Current = e.checkconfValue(ctx, n, MainConfig)
		set, operatorSet := last[n]
		if operatorSet {
			op.Where = fmt.Sprintf("%s:%d", set.File, set.Line)
		}
		switch {
		case op.Current == canonVal[n]:
			op.Status = "same"
		case operatorSet && !req.Override[n]:
			op.Status = "conflict"
			op.Reason = fmt.Sprintf("the operator sets %s to %s in %s; that file is not changed, so approve the override or remove the option", n, set.Value, op.Where)
			refuse(n + ": " + op.Reason)
		case operatorSet:
			op.Status = "override"
		default:
			op.Status = "new"
		}
		pv.Options = append(pv.Options, op)
	}
	changed := 0
	for _, o := range pv.Options {
		if o.Status == "new" || o.Status == "override" {
			changed++
		}
	}
	if changed == 0 && len(pv.Refusals) == 0 {
		refuse("every requested option already has that value; nothing to write (adopt at the observe level instead)")
	}
	if len(pv.Refusals) > 0 {
		return
	}
	pv.Fragment = renderFragment(pv.Options)
	pv.FragmentSHA256 = sha([]byte(pv.Fragment))
	// Stage a copy of the whole tree with the fragment and let unbound-checkconf judge it, then read back what really wins.
	// The agent-owned state directory does not exist on a host that never hosted a managed Unbound; MkdirTemp does not create its parent.
	if err := os.MkdirAll(e.StateDir, 0o700); err != nil {
		refuse("cannot create the state directory: " + err.Error())
		return
	}
	stage, err := os.MkdirTemp(e.StateDir, "adopt-stage-")
	if err != nil {
		refuse("cannot create the stage directory: " + err.Error())
		return
	}
	defer os.RemoveAll(stage)
	_ = os.Chmod(stage, 0o700)
	for _, f := range files {
		if f.Path == FragmentPath {
			continue
		}
		if err := writeAtomic(filepath.Join(stage, f.Path), []byte(rewriteIncludes(f.Text, stage)), 0o600); err != nil {
			refuse("cannot stage " + f.Path + ": " + err.Error())
			return
		}
	}
	if err := writeAtomic(filepath.Join(stage, FragmentPath), []byte(pv.Fragment), 0o600); err != nil {
		refuse("cannot stage the fragment: " + err.Error())
		return
	}
	staged := filepath.Join(stage, MainConfig)
	if _, stderr, err := e.R.Run(ctx, "unbound-checkconf", staged); err != nil {
		refuse("the configuration with the fragment does not validate: " + lastLine(string(stderr), err))
		return
	}
	for _, o := range pv.Options {
		if o.Status != "new" && o.Status != "override" {
			continue
		}
		if got := e.checkconfValue(ctx, o.Name, staged); got != canonVal[o.Name] {
			refuse(fmt.Sprintf("%s would be %q, not the requested value: a later setting wins over the fragment", o.Name, got))
		}
	}
	_ = hasFragment
}

func lastLine(s string, err error) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if l := strings.TrimSpace(lines[len(lines)-1]); l != "" {
		return l
	}
	return err.Error()
}

// Preview is the read-only preview: it observes and stages, and changes nothing on the host.
func (e Env) Preview(ctx context.Context, req Request) (Preview, error) {
	p, err := e.plan(ctx, req)
	return p.pv, err
}
