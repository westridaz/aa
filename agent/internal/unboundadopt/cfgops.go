package unboundadopt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Durable operation records (R6.3 C4). Every configuration change is an operation with an id chosen by the manager. The record is written
// before the first change and after every phase, so an interrupted agent, a timed-out request or a restarted manager can find out what
// really happened by READING it (GET), and never has to replay a mutation. Approval, application, verification and outcome are separate.

// Phases, in order. The terminal outcomes are committed, rolled_back, refused, stale, failed and abandoned.
const (
	PhaseApproved = "approved"
	PhaseRecorded = "recorded" // the rollback record exists and reads back
	PhaseStaged   = "staged"   // the candidate validated in a staged copy of the tree
	PhaseWritten  = "written"  // the agent-owned file was replaced
	PhaseReloaded = "reloaded"
	PhaseVerified = "verified" // runtime verification passed; the revision is not committed yet
	PhaseDone     = "done"

	OutCommitted  = "committed"
	OutRolledBack = "rolled_back"
	OutRefused    = "refused"
	OutStale      = "stale"
	OutFailed     = "failed"
	OutAbandoned  = "abandoned" // interrupted before anything was written
)

// CfgRequest is what the manager sends. It names options and values only: no path, no command, no raw configuration text.
type CfgRequest struct {
	OperationID       string            `json:"operation_id"`
	Set               map[string]string `json:"set"`
	Unset             []string          `json:"unset"`
	Override          map[string]bool   `json:"override"`
	Expand            []string          `json:"expand"` // options whose ownership expansion the operator approved (adopted target)
	AckOperatorChange bool              `json:"ack_operator_change"`
	BaseRevision      int               `json:"base_revision"`
	ObservedHash      string            `json:"observed_hash"`
	PreviewHash       string            `json:"preview_hash"`
	ApprovedBy        string            `json:"approved_by"`
	// Kind is "apply" (default) or "rollback" (restore the previous revision).
	Kind string `json:"kind"`
}

// OpRecord is the durable record of one operation.
type OpRecord struct {
	ID           string     `json:"id"`
	Kind         string     `json:"kind"`
	Request      CfgRequest `json:"request"`
	Target       string     `json:"target"`
	Phase        string     `json:"phase"`
	Approval     string     `json:"approval"`     // approved
	Application  string     `json:"application"`  // pending | written | reloaded | restored | failed
	Verification string     `json:"verification"` // pending | passed | failed | not_run
	Outcome      string     `json:"outcome"`      // "" while running
	BaseRevision int        `json:"base_revision"`
	NewRevision  int        `json:"new_revision"`
	BeforeSHA    string     `json:"before_sha256"`
	AfterSHA     string     `json:"after_sha256"`
	Changes      []string   `json:"changes"`
	Backup       BackupInfo `json:"backup"`
	Problems     []string   `json:"problems"`
	Notes        []string   `json:"notes"`
	Started      string     `json:"started"`
	Updated      string     `json:"updated"`
}

// Terminal reports whether the operation has an outcome.
func (o OpRecord) Terminal() bool { return o.Outcome != "" }

var opIDRe = regexp.MustCompile(`^[a-f0-9][a-f0-9-]{7,63}$`)

// running holds the ids of operations being executed by THIS process, so recovery never mistakes a live one for an interrupted one.
var running sync.Map

func (e Env) opPath(id string) string { return filepath.Join(e.opsDir(), id+".json") }
func (e Env) opBefore(id string) string {
	return filepath.Join(e.opsDir(), id+".before")
}

func (e Env) saveOp(o *OpRecord) error {
	o.Updated = e.now().UTC().Format(time.RFC3339)
	if o.Problems == nil {
		o.Problems = []string{}
	}
	if o.Notes == nil {
		o.Notes = []string{}
	}
	if o.Changes == nil {
		o.Changes = []string{}
	}
	if err := os.MkdirAll(e.opsDir(), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(o, "", "  ")
	return writeAtomic(e.opPath(o.ID), b, 0o600)
}

// CfgOperation returns one record by id (the reconciliation read).
func (e Env) CfgOperation(id string) (OpRecord, error) {
	if !opIDRe.MatchString(id) {
		return OpRecord{}, fmt.Errorf("%w: not an operation id", ErrRefused)
	}
	b, err := os.ReadFile(e.opPath(id))
	if err != nil {
		return OpRecord{}, fmt.Errorf("%w: no such operation", ErrNotFound)
	}
	var o OpRecord
	if err := json.Unmarshal(b, &o); err != nil {
		return OpRecord{}, fmt.Errorf("the operation record is unreadable: %w", err)
	}
	return o, nil
}

// ErrNotFound: no operation with that id.
var ErrNotFound = errors.New("not found")

func (e Env) listOps(n int) []OpRecord {
	ents, err := os.ReadDir(e.opsDir())
	out := []OpRecord{}
	if err != nil {
		return out
	}
	var names []string
	for _, d := range ents {
		if strings.HasSuffix(d.Name(), ".json") {
			names = append(names, strings.TrimSuffix(d.Name(), ".json"))
		}
	}
	for _, id := range names {
		if o, err := e.CfgOperation(id); err == nil {
			out = append(out, o)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Started > out[j].Started })
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func (e Env) pruneOps() {
	all := e.listOps(1000)
	for i := 30; i < len(all); i++ {
		if all[i].Terminal() {
			_ = os.Remove(e.opPath(all[i].ID))
			_ = os.Remove(e.opBefore(all[i].ID))
		}
	}
}

// RecoverOps finds operations that never reached an outcome because the agent stopped, and settles them by looking at the host. It never
// re-sends a change. The rules, by the last phase written:
//
//	approved, recorded, staged: nothing was written; the operation is abandoned.
//	written, reloaded: the file is put back from the operation's own copy of it, reloaded and re-verified; a file that is neither the
//	  recorded before nor the recorded after is somebody else's change and is left alone and reported.
//	verified: the runtime had passed; the revision is committed now.
func (e Env) RecoverOps(ctx context.Context) []OpRecord {
	var settled []OpRecord
	for _, o := range e.listOps(100) {
		if o.Terminal() {
			continue
		}
		if _, live := running.Load(o.ID); live {
			continue
		}
		tgt, _ := e.cfgTarget()
		o2 := o
		cur, _ := os.ReadFile(e.fs(targetPath(o.Target)))
		curSHA := ""
		if cur != nil {
			curSHA = sha(cur)
		}
		switch o.Phase {
		case PhaseApproved, PhaseRecorded, PhaseStaged:
			if curSHA != o.BeforeSHA && o.BeforeSHA != "" {
				o2.Problems = append(o2.Problems, "interrupted before a change was recorded, but the target file is not what it was: it is left as it is")
				o2.Outcome = OutFailed
			} else {
				o2.Outcome, o2.Application, o2.Verification = OutAbandoned, "pending", "not_run"
				o2.Notes = append(o2.Notes, "the agent stopped before anything was written; nothing changed")
			}
		case PhaseWritten, PhaseReloaded:
			before, berr := os.ReadFile(e.opBefore(o.ID))
			switch {
			case berr != nil || sha(before) != o.BeforeSHA:
				o2.Outcome = OutFailed
				o2.Problems = append(o2.Problems, "interrupted after the file was written and its saved previous content is missing or does not match; the file is left as it is")
			case curSHA != o.AfterSHA && curSHA != o.BeforeSHA:
				o2.Outcome = OutFailed
				o2.Problems = append(o2.Problems, "interrupted, and the target file is neither the previous nor the new content; it is left as it is (drift is reported, never repaired)")
			case tgt.Kind == "":
				o2.Outcome = OutFailed
				o2.Problems = append(o2.Problems, "interrupted, and the host is no longer in a state this agent may edit")
			default:
				obs := e.discover(ctx)
				b := e.capture(ctx, obs)
				ign := map[string]bool{}
				for _, c := range o.Changes {
					ign[c] = true
				}
				if err := e.cfgRestore(ctx, tgt, string(before), b, ign); err != nil {
					o2.Outcome = OutFailed
					o2.Application = "failed"
					o2.Problems = append(o2.Problems, "interrupted; putting the previous file back failed: "+err.Error())
				} else {
					o2.Outcome, o2.Application, o2.Verification = OutRolledBack, "restored", "passed"
					o2.Notes = append(o2.Notes, "the agent stopped after writing; the previous file was restored and verified")
				}
			}
		case PhaseVerified:
			// Verified at runtime, not committed: finish the commit from the saved texts.
			after, aerr := os.ReadFile(e.fs(targetPath(o.Target)))
			before, _ := os.ReadFile(e.opBefore(o.ID))
			if aerr != nil || sha(after) != o.AfterSHA {
				o2.Outcome = OutFailed
				o2.Problems = append(o2.Problems, "verified, but the target file changed before the commit; the revision was not committed")
			} else if err := e.commitCfg(&o2, tgt, string(before), string(after)); err != nil {
				o2.Outcome = OutFailed
				o2.Problems = append(o2.Problems, "verified, but the commit failed: "+err.Error())
			} else {
				o2.Outcome, o2.Phase = OutCommitted, PhaseDone
				o2.Notes = append(o2.Notes, "the agent stopped after verification; the revision was committed on restart")
			}
		default:
			o2.Outcome = OutFailed
		}
		_ = e.saveOp(&o2)
		settled = append(settled, o2)
	}
	return settled
}

func targetPath(kind string) string {
	if kind == TargetManaged {
		return ManagedFragmentPath
	}
	return FragmentPath
}

// small helper for tests and the server
func (e Env) hasRunning() bool {
	n := 0
	running.Range(func(any, any) bool { n++; return true })
	return n > 0
}

// CfgOperations lists the most recent operations, newest first, at most n.
func (e Env) CfgOperations(n int) []OpRecord { return e.listOps(n) }
