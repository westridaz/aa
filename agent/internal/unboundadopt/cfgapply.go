package unboundadopt

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"adguard-admin/agent/internal/roles/unbound"
	"adguard-admin/agent/internal/unbounddisc"
)

// cfgCrash is a test hook: called after every phase is saved, so a test can stop the operation exactly there (a panic) and then let
// recovery settle it. Always nil in the agent.
var cfgCrash func(phase string)

func crashPoint(phase string) {
	if cfgCrash != nil {
		cfgCrash(phase)
	}
}

// CfgOption is one option of a preview.
type CfgOption struct {
	Name      string `json:"name"`
	Label     string `json:"label"`
	Group     string `json:"group"`
	Action    string `json:"action"` // set | add | override | unset | revert | noop | conflict | refused
	Requested string `json:"requested"`
	InFile    string `json:"in_file"`   // what the agent-owned file sets now ("" when it does not)
	Effective string `json:"effective"` // what the files give now
	After     string `json:"after"`     // what the staged files give, read back from unbound-checkconf
	Source    string `json:"source"`
	Where     string `json:"where,omitempty"`
	Expansion bool   `json:"expansion"` // adds an option to what the agent owns (adopted target)
	Flag      string `json:"flag,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// CfgPreview is the exact change before any change.
type CfgPreview struct {
	Kind            string      `json:"kind"`
	Target          string      `json:"target"`
	TargetPath      string      `json:"target_path"`
	BaseRevision    int         `json:"base_revision"`
	ObservedHash    string      `json:"observed_hash"`
	OperatorHash    string      `json:"operator_hash"`
	PreviewHash     string      `json:"preview_hash"`
	Refusals        []string    `json:"refusals"`
	Warnings        []string    `json:"warnings"`
	Notes           []string    `json:"notes"`
	Options         []CfgOption `json:"options"`
	Before          string      `json:"before"`
	After           string      `json:"after"`
	BeforeSHA       string      `json:"before_sha256"`
	AfterSHA        string      `json:"after_sha256"`
	Expansion       []string    `json:"expansion"`
	OperatorChanged bool        `json:"operator_changed"`
	NeedsRestart    bool        `json:"needs_restart"`
	WillReload      bool        `json:"will_reload"`
	Untouched       []Untouched `json:"untouched"`
}

type cfgPlanned struct {
	pv    CfgPreview
	obs   unbounddisc.Observation
	tgt   Target
	want  map[string]string // option -> value the running configuration must report after the change
	names []string
	text  string
}

func (r CfgRequest) isRollback() bool { return r.Kind == "rollback" }

// stage copies the whole tree with the candidate in place of the target and lets unbound-checkconf judge it. It returns the staged main
// file path and a cleanup function, or the refusal text.
func (e Env) stage(ctx context.Context, files []ConfigFile, tgtPath, candidate string) (staged string, cleanup func(), refusal string) {
	if err := os.MkdirAll(e.StateDir, 0o700); err != nil {
		return "", func() {}, "cannot create the state directory: " + err.Error()
	}
	dir, err := os.MkdirTemp(e.StateDir, "cfg-stage-")
	if err != nil {
		return "", func() {}, "cannot create the stage directory: " + err.Error()
	}
	cleanup = func() { _ = os.RemoveAll(dir) }
	_ = os.Chmod(dir, 0o700)
	seen := false
	for _, f := range files {
		text := f.Text
		if f.Path == tgtPath {
			text, seen = candidate, true
		}
		if err := writeAtomic(filepath.Join(dir, f.Path), []byte(rewriteIncludes(text, dir)), 0o600); err != nil {
			return "", cleanup, "cannot stage " + f.Path + ": " + err.Error()
		}
	}
	if !seen {
		// the target is not reached by any include: it would have no effect at all
		return "", cleanup, "no include line of the configuration reads " + tgtPath + "; the change would have no effect"
	}
	staged = filepath.Join(dir, MainConfig)
	if _, stderr, err := e.R.Run(ctx, "unbound-checkconf", staged); err != nil {
		return "", cleanup, "the configuration with this change does not validate: " + lastLine(string(stderr), err)
	}
	return staged, cleanup, ""
}

// cfgPlan builds the preview. It writes nothing outside a private throw-away stage directory under StateDir.
func (e Env) cfgPlan(ctx context.Context, req CfgRequest) (cfgPlanned, error) {
	pv := CfgPreview{Kind: "apply", Refusals: []string{}, Warnings: []string{}, Notes: []string{}, Options: []CfgOption{}, Expansion: []string{},
		Untouched: []Untouched{}, WillReload: true}
	if req.isRollback() {
		pv.Kind = "rollback"
	}
	refuse := func(s string) { pv.Refusals = append(pv.Refusals, s) }
	pl := cfgPlanned{pv: pv, want: map[string]string{}}
	tgt, why := e.cfgTarget()
	if why != "" {
		pl.pv.Refusals = append(pl.pv.Refusals, why)
		return pl, nil
	}
	pl.tgt = tgt
	pv.Target, pv.TargetPath = tgt.Kind, tgt.Path
	if e.IsLoadBalancer != nil && e.IsLoadBalancer() {
		refuse("this host is a load balancer; Unbound configuration is not managed on a load balancer")
	}
	cur, problem := e.ownedFile(tgt)
	if problem != "" {
		refuse(problem)
	}
	cr, _ := e.loadCfg()
	pv.BaseRevision = cr.Revision
	pv.Before, pv.BeforeSHA = cur, sha([]byte(cur))
	obs := e.discover(ctx)
	pl.obs = obs
	pv.ObservedHash = obs.DiscoveryHash
	if !obs.Config.Validation.Valid {
		refuse("the current configuration does not validate; nothing is changed on top of a broken configuration")
	}
	if len(pv.Refusals) > 0 {
		pl.pv = pv
		return pl, nil
	}
	opHash, files, issues := e.operatorHash()
	pv.OperatorHash = opHash
	pv.Notes = append(pv.Notes, issues...)
	if tgt.Kind == TargetAdopted {
		if r, err := e.loadRecord(); err == nil && r.OperatorHash != opHash {
			pv.OperatorChanged = true
			pv.Warnings = append(pv.Warnings, "the operator's configuration files changed since the adoption; they are not touched, and this change is judged against their current content")
			if !req.AckOperatorChange {
				refuse("the operator's files changed since the adoption: acknowledge it to continue")
			}
		}
	}
	for _, f := range files {
		if f.Path != tgt.Path {
			pv.Untouched = append(pv.Untouched, Untouched{Path: f.Path, SHA256: sha([]byte(f.Text))})
		}
	}
	sort.Slice(pv.Untouched, func(i, j int) bool { return pv.Untouched[i].Path < pv.Untouched[j].Path })

	var all []Setting
	for _, f := range files {
		if f.Path != tgt.Path {
			all = append(all, scanSettings(f.Path, f.Text)...)
		}
	}
	operatorLast := map[string]Setting{}
	for _, s := range all {
		operatorLast[s.Key] = s
	}
	inFile := targetValues(cur)
	cache := map[string]string{}

	set := map[string]string{}   // text to write
	canon := map[string]string{} // comparison value
	var unset []string
	expand := map[string]bool{}
	for _, n := range req.Expand {
		expand[n] = true
	}

	if req.isRollback() {
		lkg, err := os.ReadFile(e.cfgLKGPath())
		if err != nil {
			refuse("there is no previous revision to restore")
			pl.pv = pv
			return pl, nil
		}
		prev := targetValues(string(lkg))
		for n, v := range prev {
			if inFile[n] != v {
				set[n] = v
			}
		}
		for n := range inFile {
			if _, ok := prev[n]; !ok {
				unset = append(unset, n)
			}
		}
		if string(lkg) == cur {
			refuse("the file already is the previous revision; nothing to restore")
		}
		pl.text = string(lkg)
	}

	// requested changes
	names := map[string]bool{}
	for n := range req.Set {
		names[n] = true
	}
	for _, n := range req.Unset {
		names[n] = true
	}
	for n := range set {
		names[n] = true
	}
	for _, n := range unset {
		names[n] = true
	}
	var order []string
	for n := range names {
		order = append(order, n)
	}
	sort.Strings(order)
	if len(order) == 0 {
		refuse("choose at least one change")
	}
	for _, n := range order {
		ce, known := catalogEntry(n)
		op := CfgOption{Name: n, Label: ce.Label, Group: ce.Group, InFile: inFile[n]}
		if !known {
			op.Label = n
		}
		op.Effective = e.checkconfValue(ctx, n, MainConfig)
		if s, ok := operatorLast[n]; ok {
			op.Where = fmt.Sprintf("%s:%d", s.File, s.Line)
			op.Source = e.fileOrigin(ctx, cache, s.File)
		} else if _, mine := inFile[n]; mine {
			op.Source = SrcAgent
		} else if len(issues) == 0 {
			op.Source = SrcDefault
		} else {
			op.Source = SrcUnknown
		}
		wantUnset := false
		for _, u := range append(append([]string(nil), req.Unset...), unset...) {
			if u == n {
				wantUnset = true
			}
		}
		if _, hasSet := req.Set[n]; hasSet && wantUnset {
			op.Action, op.Reason = "refused", "an option cannot be set and removed in the same change"
			refuse(n + ": " + op.Reason)
			pv.Options = append(pv.Options, op)
			continue
		}
		if wantUnset {
			op.Action, op.Requested = "unset", ""
			if req.isRollback() {
				op.Action = "revert"
			}
			if _, mine := inFile[n]; !mine {
				op.Action, op.Reason = "refused", "the agent-owned file does not set this option, so there is nothing to remove"
				refuse(n + ": " + op.Reason)
			} else if !known {
				op.Action, op.Reason = "refused", "not an editable option"
				refuse(n + ": " + op.Reason)
			} else {
				unset = appendOnce(unset, n)
			}
			pv.Options = append(pv.Options, op)
			continue
		}
		raw := req.Set[n]
		if r, ok := set[n]; ok && req.isRollback() {
			raw = r
		}
		c, t, err := checkValue(n, raw)
		if err != nil {
			op.Action, op.Requested, op.Reason = "refused", raw, err.Error()
			refuse(n + ": " + op.Reason)
			pv.Options = append(pv.Options, op)
			continue
		}
		op.Requested, op.Flag = t, flagFor(n, t)
		if op.Flag != "" {
			pv.Warnings = append(pv.Warnings, n+": "+op.Flag)
		}
		mineVal, mine := inFile[n]
		opSet, operatorSets := operatorLast[n]
		switch {
		case mine && sameValue(n, mineVal, c):
			op.Action = "noop"
			op.Reason = "the agent-owned file already sets this value"
		case mine:
			op.Action = "set"
		case !mine && op.Effective != "" && sameValue(n, op.Effective, c) && !req.isRollback():
			op.Action = "noop"
			op.Reason = "this value is already in effect; nothing would be written"
		case operatorSets && !req.Override[n] && !req.isRollback():
			op.Action = "conflict"
			op.Reason = fmt.Sprintf("the operator sets %s to %s in %s; that file is not changed, so approve the override or remove the option", n, opSet.Value, op.Where)
			refuse(n + ": " + op.Reason)
		case operatorSets:
			op.Action = "override"
		default:
			op.Action = "add"
		}
		if (op.Action == "add" || op.Action == "override") && tgt.Kind == TargetAdopted && !req.isRollback() {
			op.Expansion = true
			pv.Expansion = append(pv.Expansion, n)
			if !expand[n] {
				refuse(n + ": adding it extends what AdGuard Admin owns in this adopted Unbound; approve the ownership expansion for this option")
			}
		}
		if op.Action == "set" || op.Action == "add" || op.Action == "override" {
			set[n], canon[n] = t, c
		}
		pv.Options = append(pv.Options, op)
	}
	// a request option that did not make it into `set` because it is a noop is simply not written
	changed := 0
	for _, o := range pv.Options {
		switch o.Action {
		case "set", "add", "override", "unset", "revert":
			changed++
		}
	}
	if changed == 0 && len(pv.Refusals) == 0 {
		refuse("every requested option already has that value; there is nothing to change")
	}
	if len(pv.Refusals) > 0 {
		pl.pv = pv
		return pl, nil
	}
	// the candidate file
	if !req.isRollback() {
		pl.text = editText(cur, set, unset, tgt.Kind)
	} else if tgt.Kind == TargetManaged {
		pl.text = strings.Replace(pl.text, unbound.Marker, ManagedMarker, 1)
	}
	pv.After, pv.AfterSHA = pl.text, sha([]byte(pl.text))
	staged, cleanup, refusal := e.stage(ctx, files, tgt.Path, pl.text)
	defer cleanup()
	if refusal != "" {
		refuse(refusal)
		pl.pv = pv
		return pl, nil
	}
	for i := range pv.Options {
		o := &pv.Options[i]
		switch o.Action {
		case "set", "add", "override", "unset", "revert":
			o.After = e.checkconfValue(ctx, o.Name, staged)
			if (o.Action == "set" || o.Action == "add" || o.Action == "override") && !sameValue(o.Name, o.After, canon[o.Name]) {
				refuse(fmt.Sprintf("%s would be %q, not the requested value: a later setting wins over the agent-owned file", o.Name, o.After))
			}
			if o.After != "" {
				pl.want[o.Name] = o.After
			}
			pl.names = append(pl.names, o.Name)
		}
	}
	// loopback and ports must be exactly what they were
	for _, k := range []string{"interface", "port"} {
		if a, b := e.checkconfValue(ctx, k, MainConfig), e.checkconfValue(ctx, k, staged); a != b {
			refuse("the change would alter " + k + ", which this release never changes")
		}
	}
	pv.PreviewHash = canonJSON(struct {
		K, T, O, P, B, A string
		R                int
		Opts             []CfgOption
		Ref              []string
	}{pv.Kind, pv.Target, pv.ObservedHash, pv.OperatorHash, pv.BeforeSHA, pv.AfterSHA, pv.BaseRevision, pv.Options, pv.Refusals})
	pl.pv = pv
	return pl, nil
}

func appendOnce(l []string, s string) []string {
	for _, x := range l {
		if x == s {
			return l
		}
	}
	return append(l, s)
}

// CfgPreviewOf is the read-only preview: it observes and stages, and changes nothing on the host.
func (e Env) CfgPreviewOf(ctx context.Context, req CfgRequest) (CfgPreview, error) {
	pl, err := e.cfgPlan(ctx, req)
	if pl.pv.PreviewHash == "" {
		pl.pv.PreviewHash = canonJSON(pl.pv.Refusals)
	}
	return pl.pv, err
}

// ---- begin / run ----------------------------------------------------------------------------------------------------- //

// CfgBegin validates an approval and writes the operation record. It changes nothing on the host. A repeated id returns the record it made
// the first time and never starts a second run (idempotency); existing is true then.
func (e Env) CfgBegin(ctx context.Context, req CfgRequest) (op OpRecord, existing bool, err error) {
	if !opIDRe.MatchString(req.OperationID) {
		return OpRecord{}, false, fmt.Errorf("%w: the operation id must be 8 to 64 lowercase hex characters or dashes", ErrRefused)
	}
	if old, err := e.CfgOperation(req.OperationID); err == nil {
		return old, true, nil
	}
	if req.ApprovedBy == "" || req.PreviewHash == "" || req.ObservedHash == "" {
		return OpRecord{}, false, fmt.Errorf("%w: an approval needs the preview hash, the observed hash and who approved", ErrRefused)
	}
	if req.Kind != "" && req.Kind != "apply" && req.Kind != "rollback" {
		return OpRecord{}, false, fmt.Errorf("%w: unknown kind", ErrRefused)
	}
	if err := os.MkdirAll(e.StateDir, 0o700); err != nil {
		return OpRecord{}, false, err
	}
	kind := req.Kind
	if kind == "" {
		kind = "apply"
	}
	op = OpRecord{ID: req.OperationID, Kind: kind, Request: req, Phase: PhaseApproved, Approval: "approved", Application: "pending", Verification: "pending",
		BaseRevision: req.BaseRevision, Started: e.now().UTC().Format(time.RFC3339), Changes: []string{}, Problems: []string{}, Notes: []string{}}
	tgt, why := e.cfgTarget()
	if why != "" {
		op.Outcome, op.Application, op.Verification = OutRefused, "pending", "not_run"
		op.Problems = append(op.Problems, why)
		_ = e.saveOp(&op)
		return op, false, fmt.Errorf("%w: %s", ErrRefused, why)
	}
	op.Target = tgt.Kind
	if cr, _ := e.loadCfg(); cr.Revision != req.BaseRevision {
		op.Outcome, op.Verification = OutStale, "not_run"
		op.Problems = append(op.Problems, fmt.Sprintf("the configuration is at revision %d, not the %d the approval was made on", cr.Revision, req.BaseRevision))
		_ = e.saveOp(&op)
		return op, false, ErrStale
	}
	if err := e.saveOp(&op); err != nil {
		return OpRecord{}, false, err
	}
	return op, false, nil
}

// CfgApply runs the whole operation synchronously (Begin, then Run). The agent's HTTP layer calls Begin and then Run in the background.
func (e Env) CfgApply(ctx context.Context, req CfgRequest) (OpRecord, error) {
	op, existing, err := e.CfgBegin(ctx, req)
	if err != nil || existing || op.Terminal() {
		return op, err
	}
	return e.CfgRun(ctx, op.ID)
}

// CfgRun executes an approved operation: the record, the staged check, the write, the reload, the runtime verification and the commit.
func (e Env) CfgRun(ctx context.Context, id string) (OpRecord, error) {
	running.Store(id, true)
	defer running.Delete(id)
	op, err := e.CfgOperation(id)
	if err != nil {
		return op, err
	}
	if op.Phase != PhaseApproved || op.Terminal() {
		return op, nil // not ours to start: Begin made it, or it already ran
	}
	fail := func(out string, problems ...string) (OpRecord, error) {
		op.Outcome = out
		op.Problems = append(op.Problems, problems...)
		if op.Verification == "pending" {
			op.Verification = "not_run"
		}
		_ = e.saveOp(&op)
		return op, nil
	}
	pl, err := e.cfgPlan(ctx, op.Request)
	if err != nil {
		return fail(OutFailed, err.Error())
	}
	if pl.pv.ObservedHash != op.Request.ObservedHash || pl.pv.PreviewHash != op.Request.PreviewHash {
		return fail(OutStale, "the host or the preview changed since the approval; nothing was changed. Run the preview again")
	}
	if len(pl.pv.Refusals) > 0 {
		return fail(OutRefused, pl.pv.Refusals...)
	}
	tgt := pl.tgt
	op.BeforeSHA, op.AfterSHA, op.Changes = pl.pv.BeforeSHA, pl.pv.AfterSHA, pl.names
	op.NewRevision = pl.pv.BaseRevision + 1
	b := e.capture(ctx, pl.obs)
	// 7. the rollback record, read back before anything is written; and this operation's own copy of the file it replaces
	bk, err := e.makeBackup(e.now().UTC().Format("20060102T150405Z")+"-cfg-"+id[:8], []byte(pl.pv.Before), true)
	if err != nil {
		return fail(OutRefused, "no verified rollback record could be made, so nothing was changed: "+err.Error())
	}
	if err := writeAtomic(e.opBefore(id), []byte(pl.pv.Before), 0o600); err != nil {
		return fail(OutRefused, "the previous file could not be saved, so nothing was changed: "+err.Error())
	}
	op.Backup, op.Phase = bk, PhaseRecorded
	_ = e.saveOp(&op)
	crashPoint(PhaseRecorded)
	// 8. staged validation already happened in the plan
	op.Phase = PhaseStaged
	_ = e.saveOp(&op)
	crashPoint(PhaseStaged)
	// 9. atomic write
	if err := writeAtomic(e.fs(tgt.Path), []byte(pl.text), 0o644); err != nil {
		return fail(OutFailed, "the file could not be written: "+err.Error())
	}
	op.Phase, op.Application = PhaseWritten, "written"
	_ = e.saveOp(&op)
	crashPoint(PhaseWritten)
	// 10. reload
	problems := []string(nil)
	ign := map[string]bool{}
	for _, n := range pl.names {
		ign[n] = true
	}
	if err := e.reload(ctx); err != nil {
		problems = append(problems, err.Error())
	} else {
		op.Phase, op.Application = PhaseReloaded, "reloaded"
		_ = e.saveOp(&op)
		crashPoint(PhaseReloaded)
		// 11. runtime verification
		problems = e.verify(ctx, b, pl.want, ign)
		problems = append(problems, e.runtimeCheck(ctx, pl.want, &op)...)
		if len(problems) == 0 {
			if m, _, err := readBackup(bk.Path, bk.SHA256); err != nil {
				problems = append(problems, err.Error())
			} else if d := e.operatorDiff(m); len(d) > 0 {
				problems = append(problems, "the operator's files differ from the rollback record: "+strings.Join(d, ", "))
			}
		}
	}
	if len(problems) > 0 {
		op.Verification = "failed"
		op.Problems = append(op.Problems, problems...)
		if rerr := e.cfgRestore(ctx, tgt, pl.pv.Before, b, ign); rerr != nil {
			op.Application = "failed"
			op.Outcome = OutFailed
			op.Problems = append(op.Problems, "ROLLBACK FAILED; the previous file is saved at "+e.opBefore(id)+" and the rollback record at "+bk.Path+": "+rerr.Error())
		} else {
			op.Application, op.Outcome = "restored", OutRolledBack
		}
		_ = e.saveOp(&op)
		return op, nil
	}
	op.Verification, op.Phase = "passed", PhaseVerified
	_ = e.saveOp(&op)
	crashPoint(PhaseVerified)
	// 12. commit, only now
	if err := e.commitCfg(&op, tgt, pl.pv.Before, pl.text); err != nil {
		op.Outcome = OutFailed
		op.Problems = append(op.Problems, "verified, but the revision could not be committed: "+err.Error())
		_ = e.saveOp(&op)
		return op, nil
	}
	op.Phase, op.Outcome = PhaseDone, OutCommitted
	_ = e.saveOp(&op)
	crashPoint(PhaseDone)
	e.pruneOps()
	return op, nil
}

// runtimeCheck compares what the running process reports with what was approved. When the control channel does not answer at all that is
// a note, not a pass: the page then shows "not verified at runtime".
func (e Env) runtimeCheck(ctx context.Context, want map[string]string, op *OpRecord) []string {
	var bad []string
	asked, answered := 0, 0
	names := make([]string, 0, len(want))
	for n := range want {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		asked++
		got := e.runtimeValue(ctx, n)
		if got == "" {
			continue
		}
		answered++
		if !sameValue(n, got, want[n]) {
			bad = append(bad, fmt.Sprintf("the running process reports %s = %s, not the approved %s", n, got, want[n]))
		}
	}
	if asked > 0 && answered == 0 {
		op.Notes = append(op.Notes, "the control channel did not answer, so the running values were not compared; the files, the listeners, the service identity and the DNS probes were")
	}
	return bad
}

// cfgRestore puts the previous content of the agent-owned file back, reloads and verifies that the runtime is as it was before.
func (e Env) cfgRestore(ctx context.Context, tgt Target, before string, b before, ignore map[string]bool) error {
	b.Svc = e.service(ctx) // a restart done by the failed change cannot be undone; what matters now is that it stays up and unchanged
	if err := writeAtomic(e.fs(tgt.Path), []byte(before), 0o644); err != nil {
		return err
	}
	if err := e.reload(ctx); err != nil {
		return err
	}
	if p := e.verify(ctx, b, nil, ignore); len(p) > 0 {
		return fmt.Errorf("%s", strings.Join(p, "; "))
	}
	return nil
}

// commitCfg records the new applied revision, and tells the C2 or C3 record what the file now is so its own drift check stays truthful.
func (e Env) commitCfg(op *OpRecord, tgt Target, before, after string) error {
	cr, _ := e.loadCfg()
	opHash, _, _ := e.operatorHash()
	cr.Revision, cr.Target, cr.FileSHA = op.NewRevision, tgt.Kind, sha([]byte(after))
	cr.Options = targetValues(after)
	cr.OperatorHash, cr.AppliedAt, cr.ApprovedBy, cr.PreviewHash, cr.Backup = opHash, e.now().UTC().Format(time.RFC3339), op.Request.ApprovedBy, op.Request.PreviewHash, op.Backup
	e.cfgHist(&cr, op.Kind, "ok", "revision "+fmt.Sprint(op.NewRevision)+": "+strings.Join(op.Changes, ", "))
	if err := writeAtomic(e.cfgLKGPath(), []byte(before), 0o600); err != nil {
		return err
	}
	switch tgt.Kind {
	case TargetAdopted:
		r, err := e.loadRecord()
		if err != nil {
			return err
		}
		r.FragmentSHA, r.Options, r.OperatorHash = cr.FileSHA, targetValues(after), opHash
		e.hist(&r, "configure", "ok", "revision "+fmt.Sprint(op.NewRevision))
		if err := e.saveRecord(r); err != nil {
			return err
		}
	case TargetManaged:
		inst, err := unbound.LoadRecord(e.StateDir)
		if err != nil || inst == nil {
			return fmt.Errorf("the installation record is not readable")
		}
		inst.FragmentSHA = cr.FileSHA
		if v, ok := targetValues(after)["msg-cache-size"]; ok {
			if n, ok := mibOf(v); ok {
				inst.Settings.MsgCacheMiB = n
			}
		}
		if v, ok := targetValues(after)["rrset-cache-size"]; ok {
			if n, ok := mibOf(v); ok {
				inst.Settings.RRsetMiB = n
			}
		}
		if err := inst.Save(e.StateDir); err != nil {
			return err
		}
	}
	return e.saveCfg(cr)
}
