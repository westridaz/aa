package certstore

import (
	"crypto/x509"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Outcomes of a Sync.
const (
	Unchanged = "unchanged"
	Promoted  = "promoted"
	Rejected  = "rejected"
)

// Expiry states of the live certificate.
const (
	StateNone     = "none"
	StateOK       = "ok"
	StateWarning  = "warning"
	StateCritical = "critical"
	StateExpired  = "expired"
)

// Failure records the most recent refused candidate. It holds a reason word and counters only.
type Failure struct {
	Reason    string    `json:"reason"`
	Candidate string    `json:"candidate,omitempty"` // fingerprint of the refused leaf, when it parsed
	Since     time.Time `json:"since"`
	LastSeen  time.Time `json:"last_seen"`
	Count     int       `json:"count"`
}

type state struct {
	LastSync     time.Time `json:"last_sync"`
	LastPromoted time.Time `json:"last_promoted,omitempty"`
	Failure      *Failure  `json:"failure,omitempty"`
}

// Result of one Sync.
type Result struct {
	Outcome string
	Reason  string // for Rejected
	Fresh   bool   // true when the outcome is new news (a promotion, or a failure not seen before): log only then
	Gen     *Gen   // the live generation after the sync, nil if none
}

// Report is the status of certificate custody. It holds no path and no key material.
type Report struct {
	State        string    `json:"state"`
	NotAfter     time.Time `json:"not_after,omitempty"`
	DaysLeft     int       `json:"days_left,omitempty"`
	Fingerprint  string    `json:"fingerprint,omitempty"`
	Names        []string  `json:"names,omitempty"`
	KeyType      string    `json:"key_type,omitempty"`
	LastSync     time.Time `json:"last_sync,omitempty"`
	LastPromoted time.Time `json:"last_promoted,omitempty"`
	Failure      *Failure  `json:"renewal_failure,omitempty"`
	Generations  int       `json:"generations"`
}

// Syncer turns the receiver's candidate files into the store's live generation.
type Syncer struct {
	Source       Source
	Store        *Store
	Name         string
	Roots        *x509.CertPool
	MinRemaining time.Duration
	WarnDays     int // default 14
	CritDays     int // default 5
	Now          func() time.Time
	// Refuse (R6.4.3), when set, says whether a candidate leaf must not become live by this path: the manager withdrew it, or a
	// managed delivery of it failed verification here. Without it the receiver could undo an approved rollback a minute later.
	Refuse func(leafFP string, liveUsable bool) bool

	mu sync.Mutex
	st *state
}

func (y *Syncer) now() time.Time {
	if y.Now != nil {
		return y.Now()
	}
	return time.Now()
}

func (y *Syncer) statePath() string { return filepath.Join(y.Store.Dir, "state.json") }

func (y *Syncer) load() *state {
	if y.st != nil {
		return y.st
	}
	y.st = &state{}
	if raw, err := os.ReadFile(y.statePath()); err == nil {
		_ = json.Unmarshal(raw, y.st)
	}
	return y.st
}

func (y *Syncer) save() {
	raw, _ := json.Marshal(y.st)
	tmp := filepath.Join(y.Store.Dir, ".tmp-state")
	_ = os.Remove(tmp)
	if writeSynced(tmp, raw) == nil {
		_ = os.Rename(tmp, y.statePath())
	}
}

func (y *Syncer) fail(reason, candidate string, now time.Time) Result {
	st := y.load()
	fresh := true
	if f := st.Failure; f != nil && f.Reason == reason && f.Candidate == candidate {
		f.LastSeen, f.Count = now, f.Count+1
		fresh = false
	} else {
		st.Failure = &Failure{Reason: reason, Candidate: candidate, Since: now, LastSeen: now, Count: 1}
	}
	y.save()
	g, _ := y.Store.Live()
	return Result{Outcome: Rejected, Reason: reason, Fresh: fresh, Gen: g}
}

// Sync reads the candidate, validates it, and promotes it when it is a valid, different,
// not-older certificate. A refused candidate never touches the live generation.
func (y *Syncer) Sync() Result {
	y.mu.Lock()
	defer y.mu.Unlock()
	if l := y.Store.Lock(); l.TryLock() {
		defer l.Unlock()
	} else {
		g, _ := y.Store.Live() // a managed delivery is being verified: this cycle changes nothing
		return Result{Outcome: Unchanged, Gen: g}
	}
	now := y.now()
	st := y.load()
	st.LastSync = now
	if err := y.Store.Open(); err != nil {
		return y.fail(ReasonUnreadable, "", now)
	}
	certPEM, keyPEM, reason, err := y.Source.Read()
	if err != nil {
		return y.fail(reason, "", now)
	}
	_, info, reason, err := Validate(certPEM, keyPEM, Policy{Name: y.Name, Roots: y.Roots, Now: now, MinRemaining: y.MinRemaining})
	if err != nil {
		cand := ""
		if i, e := Structural(certPEM, keyPEM); e == nil {
			cand = i.Fingerprint
		}
		return y.fail(reason, cand, now)
	}
	live, _ := y.Store.Live()
	if live != nil && live.Info.Fingerprint == info.Fingerprint {
		st.Failure = nil
		y.save()
		return Result{Outcome: Unchanged, Gen: live}
	}
	if live != nil && now.Before(live.Info.NotAfter) && info.NotBefore.Before(live.Info.NotBefore) {
		// A valid but older certificate than the one serving: a replayed or rolled-back push.
		return y.fail(ReasonOlderThanLive, info.Fingerprint, now)
	}
	if y.Refuse != nil && y.Refuse(info.Fingerprint, live != nil && now.Before(live.Info.NotAfter)) {
		return y.fail(ReasonWithdrawn, info.Fingerprint, now)
	}
	g, err := y.Store.Promote(certPEM, keyPEM, info)
	if err != nil {
		return y.fail(ReasonUnreadable, info.Fingerprint, now)
	}
	st.Failure, st.LastPromoted = nil, now
	y.save()
	return Result{Outcome: Promoted, Fresh: true, Gen: g}
}

// Live returns the live generation, if any.
func (y *Syncer) Live() (*Gen, error) { return y.Store.Live() }

// Report describes custody at now.
func (y *Syncer) Report() Report {
	y.mu.Lock()
	defer y.mu.Unlock()
	now := y.now()
	st := y.load()
	r := Report{State: StateNone, LastSync: st.LastSync, LastPromoted: st.LastPromoted, Generations: len(y.Store.Generations())}
	if st.Failure != nil {
		f := *st.Failure
		r.Failure = &f
	}
	g, err := y.Store.Live()
	if err != nil {
		return r
	}
	r.NotAfter, r.Fingerprint, r.Names, r.KeyType = g.Info.NotAfter, g.Info.Fingerprint, g.Info.Names, g.Info.KeyType
	left := g.Info.NotAfter.Sub(now)
	r.DaysLeft = int(left / (24 * time.Hour))
	warn, crit := y.WarnDays, y.CritDays
	if warn <= 0 {
		warn = 14
	}
	if crit <= 0 {
		crit = 5
	}
	switch {
	case left <= 0:
		r.State, r.DaysLeft = StateExpired, 0
	case r.DaysLeft < crit:
		r.State = StateCritical
	case r.DaysLeft < warn:
		r.State = StateWarning
	default:
		r.State = StateOK
	}
	return r
}
