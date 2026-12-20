package unboundadopt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"adguard-admin/agent/internal/unbounddisc"
)

// Adoption states, as recorded and as reported to the manager.
const (
	StateNone      = "none"
	StateObserved  = "observed_only"
	StateFragment  = "adopted_fragment"
	StateReleased  = "released"
	StateDrifted   = "drifted"      // the fragment is not what was written
	StateChanged   = "host_changed" // the operator's files changed since the approval
	StateUnavail   = "unavailable"  // Unbound is not running
	StateRecovered = "rolled_back"
)

// Record is the agent's durable adoption record (root-only, StateDir/adopt.json).
type Record struct {
	Schema       int               `json:"schema"`
	State        string            `json:"state"`
	Level        string            `json:"level"`
	AdoptedAt    string            `json:"adopted_at"`
	ApprovedBy   string            `json:"approved_by"`
	ObservedHash string            `json:"observed_hash"`
	OperatorHash string            `json:"operator_hash"`
	PreviewHash  string            `json:"preview_hash"`
	AttemptID    string            `json:"attempt_id,omitempty"`
	FragmentSHA  string            `json:"fragment_sha256"`
	Options      map[string]string `json:"options"`
	LKG          LKG               `json:"last_known_good"`
	Backup       BackupInfo        `json:"backup"`
	History      []HistoryEntry    `json:"history"`
}

// LKG is what the fragment looked like before the last change: Exists false means "no fragment".
type LKG struct {
	Exists bool   `json:"exists"`
	SHA256 string `json:"sha256"`
}

type HistoryEntry struct {
	At     string `json:"at"`
	Action string `json:"action"`
	Result string `json:"result"`
	Detail string `json:"detail,omitempty"`
}

func (e Env) recordPath() string { return filepath.Join(e.StateDir, "adopt.json") }
func (e Env) lkgPath() string    { return filepath.Join(e.StateDir, "adopt-lkg.conf") }

func (e Env) loadRecord() (Record, error) {
	b, err := os.ReadFile(e.recordPath())
	if err != nil {
		return Record{State: ""}, err
	}
	var r Record
	if err := json.Unmarshal(b, &r); err != nil {
		return Record{}, err
	}
	return r, nil
}

func (e Env) saveRecord(r Record) error {
	r.Schema = 1
	if len(r.History) > 20 {
		r.History = r.History[len(r.History)-20:]
	}
	b, _ := json.MarshalIndent(r, "", "  ")
	return writeAtomic(e.recordPath(), b, 0o600)
}

func (e Env) hist(r *Record, action, result, detail string) {
	r.History = append(r.History, HistoryEntry{At: e.now().UTC().Format(time.RFC3339), Action: action, Result: result, Detail: detail})
	// the record keeps the newest entries only (the manager accepts at most 20); every configuration change adds one (R6.3 C4)
	if len(r.History) > maxHistory {
		r.History = append([]HistoryEntry(nil), r.History[len(r.History)-maxHistory:]...)
	}
}

const maxHistory = 20

// ---- runtime facts ------------------------------------------------------------------------------------------------------ //

type probe struct {
	Net, Addr, Name string
	RCode           int
	AD              bool
	OK              bool
	// Why a probe has no answer is kept apart (R6.3 C4 corrective): "timeout" (the resolver never replied inside the deadline), "refused" (nothing was
	// listening), "transport" (any other network error) or "skipped" (not asked, because three before it had already failed). An unanswered probe
	// is never read as DNSSEC rejection: only an answer carrying SERVFAIL (and no AD) is that.
	Kind   string
	Millis int64
	Err    string // the transport error text when Kind is "transport", so the record says what it was
}

// Kind values of a probe that did not answer.
const (
	kindTimeout   = "timeout"
	kindRefused   = "refused"
	kindTransport = "transport"
	kindClosed    = "closed" // the resolver closed or reset the connection without an answer: silence, like a timeout
	kindSkipped   = "skipped"
)

func classify(err error) string {
	var ne net.Error
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return kindTimeout
	case errors.Is(err, syscall.ECONNREFUSED):
		return kindRefused
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE):
		return kindClosed
	default:
		return kindTransport
	}
}

var probeNames = []string{"cloudflare.com", "dnssec-failed.org"}

func probeAddr(l unbounddisc.Listener) string {
	a := l.Address
	switch a {
	case "0.0.0.0", "*", "":
		a = "127.0.0.1"
	case "::", "[::]":
		a = "::1"
	}
	return net.JoinHostPort(a, strconv.Itoa(l.Port))
}

func (e Env) probes(ctx context.Context, ls []unbounddisc.Listener) []probe {
	return e.probesWithin(ctx, ls, 5*time.Second)
}

func (e Env) probesWithin(ctx context.Context, ls []unbounddisc.Listener, each time.Duration) []probe {
	// One after another, deliberately: on a cold, single-threaded resolver the first answer warms the cache for the next, whereas a burst of
	// concurrent validations made a slow host time out on every probe (seen live on an emulated guest).
	var out []probe
	misses := 0
	for _, l := range ls {
		if l.Role != "plain" || (l.Proto != "udp" && l.Proto != "tcp") {
			continue
		}
		for _, n := range probeNames {
			p := probe{Net: l.Proto, Addr: probeAddr(l), Name: n}
			p.Kind = kindSkipped
			if misses < 3 { // three misses in a row: the resolver is not answering, and asking the rest one by one only makes this slower
				e.ask(ctx, &p, each)
				if p.OK {
					misses = 0
				} else {
					misses++
				}
			}
			out = append(out, p)
		}
	}
	return out
}

func (e Env) ask(ctx context.Context, p *probe, each time.Duration) {
	qctx, cancel := context.WithTimeout(ctx, each)
	defer cancel()
	t0 := time.Now()
	r, err := e.query()(qctx, p.Net, p.Addr, p.Name, false)
	p.RCode, p.AD, p.OK = r.RCode, r.AD, err == nil
	p.Kind, p.Millis = classify(err), time.Since(t0).Milliseconds()
	p.Err = ""
	if p.Kind == kindTransport {
		p.Err = err.Error()
		if len(p.Err) > 80 {
			p.Err = p.Err[:80]
		}
	}
}

// reprobe asks again only the probes that did not answer.
func (e Env) reprobe(ctx context.Context, ps []probe, each time.Duration) []probe {
	out := append([]probe(nil), ps...)
	misses := 0
	for i := range out {
		if !out[i].OK && misses < 3 {
			e.ask(ctx, &out[i], each)
			if out[i].OK {
				misses = 0
			} else {
				misses++
			}
		}
	}
	return out
}

// patientProbes is for the "before" picture: a resolver that has just been started needs a moment to fetch its first answers, and a probe that
// failed only because of that would silently remove it from every later comparison. Probes that did not answer are asked twice more, with
// a longer timeout; a host that really cannot reach the internet pays about twenty seconds and then has nothing to compare, as before.
func (e Env) patientProbes(ctx context.Context, ls []unbounddisc.Listener) []probe {
	ps := e.probes(ctx, ls)
	start := time.Now()
	for try := 0; try < 2 && time.Since(start) < 30*time.Second; try++ {
		bad := false
		for _, p := range ps {
			bad = bad || !p.OK
		}
		if !bad {
			break
		}
		e.sleep(2 * e.poll())
		ps = e.reprobe(ctx, ps, 10*time.Second)
	}
	return ps
}

// worse lists the probes that were good before and are not now.
func worse(before, after []probe) []string {
	idx := map[string]probe{}
	for _, p := range after {
		idx[p.Net+"|"+p.Addr+"|"+p.Name] = p
	}
	var bad []string
	for _, b := range before {
		if !b.OK {
			continue // it did not answer before: nothing to compare with
		}
		a, ok := idx[b.Net+"|"+b.Addr+"|"+b.Name]
		desc := b.Name + " over " + b.Net + " at " + b.Addr
		switch {
		case !ok || !a.OK:
			bad = append(bad, desc+": no answer after the change"+noAnswerDetail(a))
		case a.RCode != b.RCode:
			bad = append(bad, fmt.Sprintf("%s: rcode %d before, %d after", desc, b.RCode, a.RCode))
		case b.AD && !a.AD:
			bad = append(bad, desc+": the answer lost its DNSSEC authentication")
		}
	}
	return bad
}

// noAnswerDetail says which kind of silence it was, so a timeout, a refusal and a transport error stay distinguishable in the record.
func noAnswerDetail(a probe) string {
	switch a.Kind {
	case kindTimeout:
		return fmt.Sprintf(" [timeout after %d ms]", a.Millis)
	case kindRefused:
		return " [connection refused]"
	case kindClosed:
		return " [connection closed without an answer]"
	case kindTransport:
		if a.Err != "" {
			return " [transport error: " + a.Err + "]"
		}
		return " [transport error]"
	case kindSkipped:
		return " [not asked: the probes before it had not answered]"
	}
	return ""
}

// onlyNoAnswer is true when every difference is silence that may still be a resolver that is not ready; a refusal or another transport error is
// not retried as "slow", and a changed rcode or a lost AD bit is never silence.
func onlyNoAnswer(bad []string) bool {
	for _, b := range bad {
		if !strings.Contains(b, "no answer after the change") || strings.Contains(b, "[connection refused]") || strings.Contains(b, "[transport error") {
			return false
		}
	}
	return true
}

type svcFacts struct {
	Active, PID, Enter string
}

func (e Env) service(ctx context.Context) svcFacts {
	out, _, _ := e.R.Run(ctx, "systemctl", "show", "unbound", "-p", "ActiveState", "-p", "MainPID", "-p", "ActiveEnterTimestamp")
	var f svcFacts
	for _, l := range strings.Split(string(out), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		switch k {
		case "ActiveState":
			f.Active = v
		case "MainPID":
			f.PID = v
		case "ActiveEnterTimestamp":
			f.Enter = v
		}
	}
	return f
}

func listenerKeys(ls []unbounddisc.Listener) []string {
	var k []string
	for _, l := range ls {
		k = append(k, fmt.Sprintf("%s/%s:%d/%s", l.Proto, l.Address, l.Port, l.Role))
	}
	sort.Strings(k)
	return k
}

func certKeys(cs []unbounddisc.Cert) []string {
	var k []string
	for _, c := range cs {
		k = append(k, fmt.Sprintf("%s|%s|%v|%s|%s", c.Role, c.Path, c.Exists, c.SHA256, c.SerialHex))
	}
	sort.Strings(k)
	return k
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// before is everything the verification compares against.
type before struct {
	Obs    unbounddisc.Observation
	Svc    svcFacts
	Probes []probe
}

func (e Env) capture(ctx context.Context, obs unbounddisc.Observation) before {
	return before{Obs: obs, Svc: e.service(ctx), Probes: e.patientProbes(ctx, obs.Listeners)}
}

// verify watches the instance for the window, then compares everything that must not have changed. `want` is the options that must
// now have these values (empty when the operator's own state is being restored).
func (e Env) verify(ctx context.Context, b before, want map[string]string, ignore map[string]bool) []string {
	var problems []string
	// The window is counted in polls, so it does not depend on a clock a test cannot move.
	polls := int(e.window() / e.poll())
	for i := 0; ; i++ {
		s := e.service(ctx)
		// systemd reports "reloading" for a moment after `systemctl reload` (seen on systemd 249); the same process in that state is not a change.
		transient := s.Active == "reloading" && i < polls
		if (s.Active != "active" && !transient) || s.PID != b.Svc.PID || s.Enter != b.Svc.Enter {
			problems = append(problems, fmt.Sprintf("the service changed during the reload (state %s, PID %s, started %s)", s.Active, s.PID, s.Enter))
			return problems
		}
		if i >= polls {
			break
		}
		e.sleep(e.poll())
	}
	after := e.discover(ctx)
	if !after.Config.Validation.Valid {
		problems = append(problems, "the configuration does not validate after the change")
	}
	if !sameStrings(listenerKeys(b.Obs.Listeners), listenerKeys(after.Listeners)) {
		problems = append(problems, "the listeners changed: "+strings.Join(listenerKeys(b.Obs.Listeners), ", ")+" became "+strings.Join(listenerKeys(after.Listeners), ", "))
	}
	if !sameStrings(certKeys(b.Obs.Certificates), certKeys(after.Certificates)) {
		problems = append(problems, "a DoT certificate changed")
	}
	for k, v := range b.Obs.Config.Effective {
		if ignore[k] {
			continue
		}
		if !sameStrings(v, after.Config.Effective[k]) {
			problems = append(problems, "the effective value of "+k+" changed")
		}
	}
	for k, v := range want {
		if got := e.checkconfValue(ctx, k, MainConfig); got != v {
			problems = append(problems, fmt.Sprintf("%s is %q, not %q", k, got, v))
		}
	}
	// A cold cache after a reload can make one probe time out on a busy host. A probe that did not answer is asked again (up to six times, after a
	// pause); a changed rcode or a lost AD bit is a real difference and is never retried.
	probes := e.probes(ctx, after.Listeners)
	bad := worse(b.Probes, probes)
	start := time.Now()
	for try := 0; try < 6 && len(bad) > 0 && onlyNoAnswer(bad) && time.Since(start) < 90*time.Second; try++ {
		e.sleep(2 * e.poll())
		probes = e.reprobe(ctx, probes, 10*time.Second) // a cold cache on a slow host: wait longer, and ask only what did not answer
		bad = worse(b.Probes, probes)
	}
	problems = append(problems, bad...)
	return problems
}

func (e Env) reload(ctx context.Context) error {
	if _, stderr, err := e.R.Run(ctx, "unbound-checkconf", MainConfig); err != nil {
		return fmt.Errorf("unbound-checkconf: %s", lastLine(string(stderr), err))
	}
	if _, _, err := e.R.Run(ctx, "systemctl", "reload", "unbound"); err != nil {
		return fmt.Errorf("reload: %w", err)
	}
	return nil
}

// ---- apply ---------------------------------------------------------------------------------------------------------------- //

// Result is what apply, rollback and release return.
type Result struct {
	State      string     `json:"state"`
	Changed    bool       `json:"changed"`
	RolledBack bool       `json:"rolled_back"`
	Problems   []string   `json:"problems"`
	Backup     BackupInfo `json:"backup"`
	Record     Record     `json:"record"`
}

// Apply adopts at the approved level. The approval must match a fresh preview exactly; a changed host is refused as stale.
func (e Env) Apply(ctx context.Context, req Request) (Result, error) {
	// An approved mutation does not depend on the HTTP request that carried it: a client that goes away (the manager's read timeout) must not cancel
	// the verification or the rollback. The operation has its own explicit budget; the rollback gets a separate one (recoveryContext).
	ctx, cancel := e.operationContext(ctx)
	defer cancel()
	if req.ApprovedBy == "" || req.PreviewHash == "" || req.ObservedHash == "" {
		return Result{}, fmt.Errorf("%w: an approval needs the preview hash, the observed hash and who approved", ErrRefused)
	}
	if err := os.MkdirAll(e.StateDir, 0o700); err != nil {
		return Result{}, err
	}
	p, err := e.plan(ctx, req)
	if err != nil {
		return Result{}, err
	}
	if p.pv.ObservedHash != req.ObservedHash || p.pv.PreviewHash != req.PreviewHash {
		return Result{}, ErrStale
	}
	if len(p.pv.Refusals) > 0 {
		return Result{}, fmt.Errorf("%w: %s", ErrRefused, strings.Join(p.pv.Refusals, "; "))
	}
	rec := Record{Schema: 1, Level: req.Level, ApprovedBy: req.ApprovedBy, ObservedHash: p.pv.ObservedHash, OperatorHash: p.pv.OperatorHash,
		PreviewHash: p.pv.PreviewHash, AttemptID: req.AttemptID, Options: map[string]string{}, History: nil}
	if old, err := e.loadRecord(); err == nil {
		rec.History = old.History
	}
	rec.AdoptedAt = e.now().UTC().Format(time.RFC3339)
	if req.Level == LevelObserve {
		rec.State = StateObserved
		e.hist(&rec, "adopt", "ok", "observe only; the host was not changed")
		if err := e.saveRecord(rec); err != nil {
			return Result{}, err
		}
		return Result{State: rec.State, Problems: []string{}, Record: rec}, nil
	}

	b := e.capture(ctx, p.obs)
	bk, err := e.makeBackup(e.now().UTC().Format("20060102T150405Z")+"-"+p.pv.ObservedHash[:8], nil, false)
	if err != nil {
		return Result{}, err
	}
	rec.Backup = bk
	rec.LKG = LKG{Exists: false}
	want := map[string]string{}
	for _, o := range p.pv.Options {
		if o.Status == "new" || o.Status == "override" {
			want[o.Name] = o.Requested
			rec.Options[o.Name] = o.Requested
		}
	}
	canon := map[string]string{}
	for k, v := range want {
		_, c, _, _ := normalizeOptions(map[string]string{k: v})
		canon[k] = c[k]
	}
	rec.FragmentSHA = p.pv.FragmentSHA256
	if err := writeAtomic(e.fs(FragmentPath), []byte(p.pv.Fragment), 0o644); err != nil {
		return Result{}, err
	}
	problems := []string(nil)
	if err := e.reload(ctx); err != nil {
		problems = append(problems, err.Error())
	} else {
		ignore := map[string]bool{}
		for k := range want {
			ignore[k] = true
		}
		problems = e.verify(ctx, b, canon, ignore)
	}
	if len(problems) == 0 {
		if m, _, err := readBackup(bk.Path, bk.SHA256); err != nil {
			problems = append(problems, err.Error())
		} else if d := e.operatorDiff(m); len(d) > 0 {
			problems = append(problems, "the operator's files differ from the rollback record: "+strings.Join(d, ", "))
		}
	}
	if len(problems) > 0 {
		ign := map[string]bool{}
		for k := range want {
			ign[k] = true
		}
		// The verification may have used up (or lost) its deadline; the restoration has a budget of its own.
		rctx, rcancel := e.recoveryContext(ctx)
		_, rbErr := e.restoreFromBackup(rctx, bk, b, ign)
		rcancel()
		outcome := "rolled_back"
		rec.State = StateRecovered
		if rbErr != nil {
			rec.State, outcome = StateDrifted, "rollback_failed"
			problems = append(problems, "ROLLBACK FAILED, remove the fragment by hand (the rollback record is "+bk.Path+"): "+rbErr.Error())
		}
		// the record keeps the real verification and rollback errors, so the manager can show them after a lost response
		e.hist(&rec, "adopt", outcome, strings.Join(problems, "; "))
		if err := e.saveRecord(rec); err != nil {
			problems = append(problems, "THE TERMINAL RECORD COULD NOT BE SAVED ("+err.Error()+"): the outcome above is not recorded on this host")
		}
		return Result{State: rec.State, RolledBack: rbErr == nil, Problems: problems, Backup: bk, Record: rec}, nil
	}
	rec.State = StateFragment
	e.hist(&rec, "adopt", "ok", "fragment written, reloaded and verified")
	if err := e.saveRecord(rec); err != nil {
		// An adoption that cannot be recorded must not stay in place unrecorded: undo it (with the recovery budget) and say so.
		rctx, rcancel := e.recoveryContext(ctx)
		ign := map[string]bool{}
		for k := range want {
			ign[k] = true
		}
		_, rbErr := e.restoreFromBackup(rctx, bk, b, ign)
		rcancel()
		if rbErr != nil {
			return Result{}, fmt.Errorf("the adoption record could not be saved (%v) and undoing the change failed too (%v): remove the fragment by hand, the rollback record is %s", err, rbErr, bk.Path)
		}
		return Result{}, fmt.Errorf("the adoption record could not be saved (%v): the change was undone and the host is as it was", err)
	}
	return Result{State: rec.State, Changed: true, Problems: []string{}, Backup: bk, Record: rec}, nil
}

// restoreFragment returns the fragment to the last-known-good state, reloads and verifies that the operator's runtime is as before.
func (e Env) restoreFragment(ctx context.Context, lkg LKG, b before, ignore map[string]bool) error {
	// If the service was restarted by the change that is being undone, that restart cannot be undone: what matters now is that the
	// configuration is the operator's again and the service stays up and unchanged from here.
	b.Svc = e.service(ctx)
	if lkg.Exists {
		old, err := os.ReadFile(e.lkgPath())
		if err != nil {
			return err
		}
		if err := writeAtomic(e.fs(FragmentPath), old, 0o644); err != nil {
			return err
		}
	} else if err := os.Remove(e.fs(FragmentPath)); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := e.reload(ctx); err != nil {
		return err
	}
	if lkg.Exists {
		for k := range b.Obs.Config.Effective {
			ignore[k] = true
		}
	}
	if p := e.verify(ctx, b, nil, ignore); len(p) > 0 {
		return errors.New(strings.Join(p, "; "))
	}
	return nil
}

// Rollback restores the state before the last adoption change.
func (e Env) Rollback(ctx context.Context, req Request) (Result, error) {
	ctx, cancel := e.operationContext(ctx)
	defer cancel()
	rec, err := e.loadRecord()
	if err != nil || rec.State == "" {
		return Result{}, fmt.Errorf("%w: nothing is adopted", ErrRefused)
	}
	obs := e.discover(ctx)
	b := e.capture(ctx, obs)
	ign := map[string]bool{}
	for k := range rec.Options {
		ign[k] = true
	}
	var rbErr error
	note := ""
	if rec.Backup.Path != "" {
		note, rbErr = e.restoreFromBackup(ctx, rec.Backup, b, ign)
	} else {
		rbErr = e.restoreFragment(ctx, rec.LKG, b, ign)
	}
	if rbErr != nil {
		e.hist(&rec, "rollback", "failed", rbErr.Error())
		_ = e.saveRecord(rec)
		return Result{State: rec.State, Problems: []string{rbErr.Error()}, Record: rec}, nil
	}
	rec.State = StateRecovered
	e.hist(&rec, "rollback", "ok", "restored the last-known-good state")
	if err := e.saveRecord(rec); err != nil {
		return Result{}, err
	}
	notes := []string{}
	if note != "" {
		notes = append(notes, note)
	}
	return Result{State: rec.State, Changed: true, RolledBack: true, Problems: notes, Record: rec}, nil
}

// Release stops managing. The fragment stays unless remove_fragment is asked for; removing it is a reload with the same safeguards.
func (e Env) Release(ctx context.Context, req Request) (Result, error) {
	ctx, cancel := e.operationContext(ctx)
	defer cancel()
	rec, err := e.loadRecord()
	if err != nil || rec.State == "" || rec.State == StateReleased {
		return Result{}, fmt.Errorf("%w: nothing is adopted", ErrRefused)
	}
	res := Result{Problems: []string{}}
	if req.RemoveFragment && rec.Level == LevelFragment {
		if _, err := os.Stat(e.fs(FragmentPath)); err == nil {
			b := e.capture(ctx, e.discover(ctx))
			old, _ := os.ReadFile(e.fs(FragmentPath))
			_ = writeAtomic(e.lkgPath(), old, 0o600)
			bk, err := e.makeBackup(e.now().UTC().Format("20060102T150405Z")+"-release", old, true)
			if err != nil {
				return Result{}, err
			}
			res.Backup = bk
			if err := os.Remove(e.fs(FragmentPath)); err != nil {
				return Result{}, err
			}
			ignore := map[string]bool{}
			for k := range rec.Options {
				ignore[k] = true
			}
			var problems []string
			if err := e.reload(ctx); err != nil {
				problems = append(problems, err.Error())
			} else {
				problems = e.verify(ctx, b, nil, ignore)
			}
			if len(problems) > 0 {
				_ = writeAtomic(e.fs(FragmentPath), old, 0o644)
				rctx, rcancel := e.recoveryContext(ctx)
				rerr := e.reload(rctx)
				rcancel()
				e.hist(&rec, "release", "rolled_back", strings.Join(problems, "; "))
				_ = e.saveRecord(rec)
				if rerr != nil {
					problems = append(problems, "the fragment was put back but the reload failed: "+rerr.Error())
				}
				res.State, res.RolledBack, res.Problems, res.Record = rec.State, true, problems, rec
				return res, nil
			}
			res.Changed = true
		}
	}
	rec.State = StateReleased
	e.hist(&rec, "release", "ok", fmt.Sprintf("fragment removed: %v", res.Changed))
	if err := e.saveRecord(rec); err != nil {
		return Result{}, err
	}
	res.State, res.Record = rec.State, rec
	return res, nil
}

// Status is cheap: files and one systemctl call. It never repairs anything.
type Status struct {
	State        string   `json:"state"`
	Level        string   `json:"level"`
	Record       *Record  `json:"record,omitempty"`
	Reasons      []string `json:"reasons"`
	FragmentSHA  string   `json:"fragment_sha256,omitempty"`
	OperatorHash string   `json:"operator_hash,omitempty"`
}

func (e Env) Status(ctx context.Context) Status {
	st := Status{State: StateNone, Reasons: []string{}}
	rec, err := e.loadRecord()
	if err != nil || rec.State == "" {
		return st
	}
	st.State, st.Level, st.Record = rec.State, rec.Level, &rec
	if rec.State == StateReleased || rec.State == StateRecovered {
		return st
	}
	oh, _, _ := e.operatorHash()
	st.OperatorHash = oh
	if oh != rec.OperatorHash {
		st.State = StateChanged
		st.Reasons = append(st.Reasons, "the operator's configuration files changed since the approval")
	}
	if rec.Level == LevelFragment {
		b, err := os.ReadFile(e.fs(FragmentPath))
		if err != nil {
			st.State = StateDrifted
			st.Reasons = append(st.Reasons, "the fragment is missing")
		} else if st.FragmentSHA = sha(b); st.FragmentSHA != rec.FragmentSHA {
			st.State = StateDrifted
			st.Reasons = append(st.Reasons, "the fragment was changed after it was written")
		}
	}
	if s := e.service(ctx); s.Active != "active" {
		st.State = StateUnavail
		st.Reasons = append(st.Reasons, "unbound is not running ("+s.Active+")")
	}
	return st
}
