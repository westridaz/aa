// Package certdeliver takes a certificate the manager delivers to THIS host and makes it live, safely (R6.4.3).
//
// It adds a second source to the certificate store of R5; it adds no second store. The sequence is: refuse what this host may not
// have (no authorization, an IPVS director, an older certificate without an approved rollback), validate again with the agent's own
// rules, store a complete generation, switch the store's one symbolic link, look at what each running service REALLY serves over
// IPv4 and IPv6, and return to the last known good generation when that is not the delivered certificate. A return that cannot be
// shown is reported as unproven, never as clean.
//
// The private key arrives in one request body, lives in memory and in the root-only store, and appears in no reply, log line,
// error or state file. Every refusal is a fixed reason word.
package certdeliver

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"adguard-admin/agent/internal/certstore"
	"adguard-admin/agent/internal/dnsprobe"
	"adguard-admin/agent/internal/dohgw"
)

// Capability is listed by the agent only while delivery is authorized on this host.
const Capability = "certificates.delivery.v1"

// MaxBody bounds a delivery request.
const MaxBody = 128 << 10

// Phases of a delivery.
const (
	PhaseIdle       = "idle"
	PhaseActivating = "activating" // journalled before the switch
	PhaseVerifying  = "verifying"
	PhaseVerified   = "verified"    // every running encrypted service serves it
	PhaseStored     = "stored"      // live in the store, but no service on this host uses the store: nothing to verify
	PhaseRolledBack = "rolled_back" // the previous generation is live again
	PhaseFailed     = "failed"
)

// Reason words of this package (certstore's words are used where the check is the same).
const (
	ReasonLocked        = "delivery_not_authorized"
	ReasonDirector      = "director_host"
	ReasonBusy          = "delivery_in_progress"
	ReasonBadRequest    = "bad_request"
	ReasonFingerprint   = "fingerprint_mismatch"
	ReasonOlder         = certstore.ReasonOlderThanLive
	ReasonStore         = "store_error"
	ReasonNotServed     = "not_served"
	ReasonPlainDNS      = "plain_dns_stopped"
	ReasonGateway       = "gateway_refused"
	ReasonKeyExposed    = "key_readable_by_service_user"
	ReasonInterrupted   = "interrupted_before_the_switch"
	ReasonServiceCannot = "service_user_cannot_read"
)

// Mirror asks for the optional copy at the fixed AdGuard Home paths.
type MirrorRequest struct {
	Enabled bool `json:"enabled"`
	// TakeoverFingerprint is the leaf fingerprint of the files another writer left there, as the operator saw and approved it.
	TakeoverFingerprint string `json:"takeover_fingerprint,omitempty"`
}

// Request is one delivery.
type Request struct {
	DeliveryID       string         `json:"delivery_id"`
	Generation       int            `json:"generation"`
	TLSName          string         `json:"tls_name"`
	LeafFingerprint  string         `json:"leaf_fingerprint"`
	ChainFingerprint string         `json:"chain_fingerprint"`
	CertificatePEM   string         `json:"certificate_pem"`
	PrivateKeyPEM    string         `json:"private_key_pem"`
	AllowOlder       bool           `json:"allow_older,omitempty"` // an approved rollback; a plain delivery never goes back
	Withdrawn        []string       `json:"withdrawn,omitempty"`   // leaf fingerprints the receiver path must not bring back
	Mirror           *MirrorRequest `json:"mirror,omitempty"`
	VerifySeconds    int            `json:"verify_seconds,omitempty"` // 5..300, default 90
}

// Target is one thing to look at. Addr "" means the host has no address of that family: reported, not a failure.
type Target struct {
	Protocol string // dot, doh, doq, dns (plain)
	Family   string // ipv4, ipv6
	Addr     string
	TLSName  string
}

// Check is the outcome for one target. It names no address: a fixed vocabulary only.
type Check struct {
	Protocol string `json:"protocol"`
	Family   string `json:"family"`
	OK       bool   `json:"ok"`
	Result   string `json:"result"` // served, not_present, other_certificate, no_valid_answer, answers, was_not_answering_before
}

// Access is what a service user can really do with the key file, measured by the kernel as that user.
type Access struct {
	User     string `json:"user"`
	File     string `json:"file"` // store_key or mirror_key
	Expected string `json:"expected"`
	Result   string `json:"result"` // readable, not_readable, no_such_user, not_measured
	OK       bool   `json:"ok"`
}

// Status is what the manager reads. It holds no path and no key material.
type Status struct {
	Authorized       bool      `json:"authorized"`
	Phase            string    `json:"phase"`
	DeliveryID       string    `json:"delivery_id,omitempty"`
	Generation       int       `json:"generation,omitempty"`
	LeafFingerprint  string    `json:"leaf_fingerprint,omitempty"`
	ChainFingerprint string    `json:"chain_fingerprint,omitempty"`
	Reason           string    `json:"reason,omitempty"`
	RollbackProven   *bool     `json:"rollback_proven,omitempty"`
	Checks           []Check   `json:"checks,omitempty"`
	Access           []Access  `json:"access,omitempty"`
	StartedAt        time.Time `json:"started_at,omitzero"`
	FinishedAt       time.Time `json:"finished_at,omitzero"`

	Live   *LiveInfo    `json:"live,omitempty"`
	Mirror MirrorStatus `json:"mirror"`
}

// LiveInfo is the generation the store serves now, whatever its source.
type LiveInfo struct {
	LeafFingerprint  string    `json:"leaf_fingerprint"`
	ChainFingerprint string    `json:"chain_fingerprint"`
	NotAfter         time.Time `json:"not_after"`
	Managed          bool      `json:"managed"`
}

// record is what survives a restart.
type record struct {
	Status    Status          `json:"status"`
	PrevGen   string          `json:"prev_gen,omitempty"`
	NewGen    string          `json:"new_gen,omitempty"`
	Baseline  map[string]bool `json:"baseline,omitempty"` // what answered before the switch
	Verify    int             `json:"verify_seconds,omitempty"`
	TLSName   string          `json:"tls_name,omitempty"`
	Withdrawn []string        `json:"withdrawn,omitempty"`
	Failed    []string        `json:"failed,omitempty"` // leaves whose delivery failed verification here
	MirrorReq *MirrorRequest  `json:"mirror_request,omitempty"`
	Mirror    mirrorRecord    `json:"mirror"`
}

// Engine runs deliveries for one host, one at a time.
type Engine struct {
	Store     *certstore.Store
	StatePath string
	Logger    *log.Logger
	Ctx       context.Context
	Now       func() time.Time
	Roots     *x509.CertPool // nil: the system trust store. Only tests set it; nothing in a request can.

	// Allowed is the operator's authorization on this host; Director says whether it balances for a zone with IPVS.
	Allowed  func() bool
	Director func() bool
	// Targets lists the running services that read the store, and plain DNS.
	Targets func() []Target
	// GatewaySocket is where a running DoH gateway takes a renewed certificate.
	GatewaySocket string
	// Reload tells AdGuard Home to read its certificate files again. It is needed: AdGuard Home watches the directory the live link
	// resolved to when it started, so switching the link gives it no event and it would serve the old certificate until a restart.
	// A failure is not judged here; what is served decides.
	Reload func()
	// Probe looks at one encrypted target; Plain asks one plain DNS question. nil uses the real ones.
	Probe func(t Target, timeout time.Duration) (leaf, chain string, err error)
	Plain func(addr string) error
	// ReadableBy measures a file as a service user; ServiceUser names the user AdGuard Home runs as ("" = root).
	ReadableBy  func(user, path string) string
	ServiceUser func() string
	Mirror      *Mirror
	Poll        time.Duration // between verification rounds, default 2 s

	mu  sync.Mutex
	rec *record
	wg  sync.WaitGroup
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Engine) logf(f string, a ...any) {
	if e.Logger != nil {
		e.Logger.Printf("certificate delivery: "+f, a...)
	}
}

func (e *Engine) allowed() bool { return e.Allowed != nil && e.Allowed() }

// load returns the persisted record; the caller holds e.mu.
func (e *Engine) load() *record {
	if e.rec == nil {
		e.rec = &record{Status: Status{Phase: PhaseIdle}}
		if raw, err := os.ReadFile(e.StatePath); err == nil {
			var r record
			if json.Unmarshal(raw, &r) == nil && r.Status.Phase != "" {
				e.rec = &r
			}
		}
	}
	return e.rec
}

// save writes the record durably; the caller holds e.mu.
func (e *Engine) save() error {
	raw, err := json.Marshal(e.rec)
	if err != nil {
		return err
	}
	return writeAtomic(e.StatePath, raw, 0o600)
}

func (e *Engine) update(f func(*record)) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	f(e.load())
	return e.save()
}

// RefuseReceiver is certstore.Syncer's Refuse: a leaf the manager withdrew is never taken from the receiver's files; a leaf whose
// delivery failed verification here is not either, unless nothing usable is live (then a doubtful certificate beats none).
func (e *Engine) RefuseReceiver(leaf string, liveUsable bool) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	r := e.load()
	return contains(r.Withdrawn, leaf) || (liveUsable && contains(r.Failed, leaf))
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

func without(l []string, v string) []string {
	var out []string
	for _, x := range l {
		if x != v {
			out = append(out, x)
		}
	}
	return out
}

// Refusal is an error with a reason word and the HTTP status that fits it.
type Refusal struct {
	Reason string
	Code   int
}

func (r *Refusal) Error() string { return r.Reason }

func refuse(code int, reason string) *Refusal { return &Refusal{Reason: reason, Code: code} }

var (
	idRE = regexp.MustCompile(`^[a-f0-9][a-f0-9-]{7,63}$`)
	fpRE = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

func (q *Request) check() bool {
	if !idRE.MatchString(q.DeliveryID) || q.Generation < 1 || !fpRE.MatchString(q.LeafFingerprint) || !fpRE.MatchString(q.ChainFingerprint) || len(q.Withdrawn) > 64 {
		return false
	}
	for _, w := range q.Withdrawn {
		if !fpRE.MatchString(w) || w == q.LeafFingerprint {
			return false
		}
	}
	if q.Mirror != nil && q.Mirror.TakeoverFingerprint != "" && !fpRE.MatchString(q.Mirror.TakeoverFingerprint) {
		return false
	}
	if q.VerifySeconds == 0 {
		q.VerifySeconds = 90
	}
	if q.VerifySeconds < 5 || q.VerifySeconds > 300 {
		return false
	}
	_, err := dnsprobe.ValidTLSName(q.TLSName)
	return err == nil
}

// Submit validates and activates a delivery and returns while its verification runs. The answer is the START of the delivery; the
// outcome is read with Status.
func (e *Engine) Submit(q Request) (Status, *Refusal) {
	if !e.allowed() {
		return e.Status(), refuse(http.StatusForbidden, ReasonLocked)
	}
	if e.Director != nil && e.Director() {
		return e.Status(), refuse(http.StatusConflict, ReasonDirector)
	}
	if !q.check() {
		return e.Status(), refuse(http.StatusBadRequest, ReasonBadRequest)
	}
	certPEM, keyPEM := []byte(q.CertificatePEM), []byte(q.PrivateKeyPEM)
	_, info, reason, err := certstore.Validate(certPEM, keyPEM, certstore.Policy{Name: q.TLSName, Roots: e.Roots, Now: e.now()})
	if err != nil {
		return e.Status(), refuse(http.StatusUnprocessableEntity, reason)
	}
	if info.Fingerprint != q.LeafFingerprint || info.ChainFP != q.ChainFingerprint {
		return e.Status(), refuse(http.StatusUnprocessableEntity, ReasonFingerprint)
	}
	lock := e.Store.Lock()
	if !lock.TryLock() {
		return e.Status(), refuse(http.StatusConflict, ReasonBusy)
	}
	st, ref := e.activate(q, certPEM, keyPEM, info)
	if ref != nil {
		lock.Unlock()
		return st, ref
	}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer lock.Unlock()
		e.finish()
	}()
	return st, nil
}

// activate journals, stores and switches. The caller holds the store lock.
func (e *Engine) activate(q Request, certPEM, keyPEM []byte, info certstore.Info) (Status, *Refusal) {
	if err := e.Store.Open(); err != nil {
		return e.Status(), refuse(http.StatusInternalServerError, ReasonStore)
	}
	live, _ := e.Store.Live()
	now := e.now()
	same := live != nil && live.Info.Fingerprint == info.Fingerprint && live.Info.ChainFP == info.ChainFP
	if live != nil && !same && !q.AllowOlder && now.Before(live.Info.NotAfter) && info.NotAfter.Before(live.Info.NotAfter) {
		return e.Status(), refuse(http.StatusConflict, ReasonOlder)
	}
	prev := ""
	if live != nil {
		prev = live.Name
	}
	base := e.baseline()
	if err := e.update(func(r *record) {
		r.Status = Status{Phase: PhaseActivating, DeliveryID: q.DeliveryID, Generation: q.Generation, LeafFingerprint: info.Fingerprint,
			ChainFingerprint: info.ChainFP, StartedAt: now.UTC()}
		r.PrevGen, r.NewGen, r.Baseline, r.Verify, r.TLSName = prev, "", base, q.VerifySeconds, q.TLSName
		r.Withdrawn, r.MirrorReq = append([]string(nil), q.Withdrawn...), q.Mirror
	}); err != nil {
		return e.Status(), refuse(http.StatusInternalServerError, ReasonStore)
	}
	name := prev
	if !same {
		g, err := e.Store.PromoteManaged(certPEM, keyPEM, info)
		if err != nil {
			_ = e.update(func(r *record) {
				r.Status.Phase, r.Status.Reason, r.Status.FinishedAt = PhaseFailed, ReasonStore, e.now().UTC()
			})
			return e.Status(), refuse(http.StatusInternalServerError, ReasonStore)
		}
		name = g.Name
	}
	_ = e.update(func(r *record) { r.Status.Phase, r.NewGen = PhaseVerifying, name })
	e.logf("generation %d is live in the store; verifying what is served", q.Generation)
	return e.Status(), nil
}

// Recover settles a delivery the agent was in the middle of when it stopped. It never repeats the switch: it looks at the store.
func (e *Engine) Recover() {
	e.mu.Lock()
	r := e.load()
	phase, prev, newGen := r.Status.Phase, r.PrevGen, r.NewGen
	rec := *r
	e.mu.Unlock()
	if phase != PhaseActivating && phase != PhaseVerifying {
		return
	}
	lock := e.Store.Lock()
	lock.Lock()
	live, _ := e.Store.Live()
	if phase == PhaseActivating && (live == nil || live.Name == prev) {
		_ = e.update(func(r *record) {
			r.Status.Phase, r.Status.Reason, r.Status.FinishedAt = PhaseFailed, ReasonInterrupted, e.now().UTC()
		})
		lock.Unlock()
		e.logf("a delivery was interrupted before the switch; nothing changed")
		return
	}
	name := ""
	if live != nil {
		name = live.Name
	}
	returning := phase == PhaseVerifying && newGen != prev && name == prev // it stopped while going back
	if !returning && name != "" {
		_ = e.update(func(r *record) { r.Status.Phase, r.NewGen = PhaseVerifying, name })
	}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer lock.Unlock()
		if returning {
			e.rollback(rec, e.targets(), nil, nil, ReasonNotServed)
			return
		}
		e.finish()
	}()
}

// Wait blocks until no delivery runs (shutdown and tests).
func (e *Engine) Wait() { e.wg.Wait() }

func (e *Engine) ctx() context.Context {
	if e.Ctx != nil {
		return e.Ctx
	}
	return context.Background()
}

// finish verifies, and returns to the previous generation when the delivered one is not what is served.
func (e *Engine) finish() {
	e.mu.Lock()
	r := *e.load()
	e.mu.Unlock()
	leaf, chain := r.Status.LeafFingerprint, r.Status.ChainFingerprint
	targets := e.targets()
	reason := e.announce(targets)
	var checks []Check
	if reason == "" {
		var ok, cancelled bool
		checks, ok, cancelled = e.verify(targets, leaf, chain, r.Baseline, false, time.Duration(r.Verify)*time.Second)
		if cancelled {
			return // the agent is stopping: the journal says "verifying" and Recover settles it at the next start
		}
		if !ok {
			reason = reasonOf(checks)
		}
	}
	access := e.accessOf(e.Store.LiveKeyPath(), "store_key")
	if reason == "" {
		reason = accessReason(access)
	}
	if reason != "" {
		e.rollback(r, targets, checks, access, reason)
		return
	}
	phase := PhaseStored
	for _, c := range checks {
		if c.Result == "served" {
			phase = PhaseVerified
		}
	}
	_ = e.update(func(r *record) {
		r.Status.Phase, r.Status.Reason, r.Status.Checks, r.Status.Access = phase, "", checks, access
		r.Status.FinishedAt, r.Failed = e.now().UTC(), without(r.Failed, leaf)
	})
	e.logf("finished: %s", phase)
	e.applyMirror()
}

func reasonOf(checks []Check) string {
	for _, c := range checks {
		if !c.OK && c.Protocol == "dns" {
			return ReasonPlainDNS
		}
	}
	return ReasonNotServed
}

func (e *Engine) rollback(r record, targets []Target, checks []Check, access []Access, reason string) {
	leaf := r.Status.LeafFingerprint
	proven := false
	if r.NewGen != r.PrevGen { // a repeated delivery of the live generation has nothing to return to
		if err := e.Store.Restore(r.PrevGen, r.NewGen); err != nil {
			e.logf("the previous generation could not be restored")
		} else if r.PrevGen == "" {
			proven = true // nothing was live before, and nothing is now
			_, err := e.Store.Live()
			proven = err != nil
		} else if live, err := e.Store.Live(); err == nil && live.Name == r.PrevGen {
			gw := e.announce(targets)
			_, ok, cancelled := e.verify(targets, live.Info.Fingerprint, live.Info.ChainFP, r.Baseline, true, time.Duration(r.Verify)*time.Second)
			if cancelled {
				return // the agent is stopping; Recover finishes the rollback
			}
			proven = ok && gw == ""
		}
	}
	phase := PhaseRolledBack
	if r.NewGen == r.PrevGen {
		phase = PhaseFailed
	}
	_ = e.update(func(rec *record) {
		rec.Status.Phase, rec.Status.Reason, rec.Status.Checks, rec.Status.Access = phase, reason, checks, access
		rec.Status.FinishedAt = e.now().UTC()
		if phase == PhaseRolledBack {
			rec.Status.RollbackProven = &proven
			if !contains(rec.Failed, leaf) {
				rec.Failed = append(rec.Failed, leaf)
				if len(rec.Failed) > 16 {
					rec.Failed = rec.Failed[1:]
				}
			}
		}
	})
	e.logf("the delivered certificate was not accepted (%s); phase %s, proven %v", reason, phase, proven)
}

func (e *Engine) targets() []Target {
	if e.Targets == nil {
		return nil
	}
	return e.Targets()
}

func key(t Target) string { return t.Protocol + "/" + t.Family + "/" + t.Addr }

// baseline records what answered before the switch, so an outage that already existed is not blamed on the delivery.
func (e *Engine) baseline() map[string]bool {
	out := map[string]bool{}
	for _, t := range e.targets() {
		if t.Addr == "" {
			continue
		}
		if t.Protocol == "dns" {
			out[key(t)] = e.plain(t.Addr) == nil
			continue
		}
		_, _, err := e.probe(t, 3*time.Second)
		out[key(t)] = err == nil
	}
	return out
}

func (e *Engine) plain(addr string) error {
	if e.Plain != nil {
		return e.Plain(addr)
	}
	return dnsprobe.Probe(addr, "", 3*time.Second)
}

func (e *Engine) probe(t Target, d time.Duration) (string, string, error) {
	if e.Probe != nil {
		return e.Probe(t, d)
	}
	certs, err := dnsprobe.ProbeServed(t.Protocol, t.Addr, t.TLSName, d, e.Roots)
	if err != nil {
		return "", "", err
	}
	var rest [][]byte
	for _, c := range certs[1:] {
		rest = append(rest, c.Raw)
	}
	return certstore.Fingerprint(certs[0].Raw), certstore.ChainFingerprint(rest), nil
}

// verify polls until every present target serves exactly this leaf AND chain, or the time is up. returning is set while going back to
// the previous generation: a service that did not answer before the delivery either is then not evidence against the return.
func (e *Engine) verify(ts []Target, leaf, chain string, base map[string]bool, returning bool, limit time.Duration) (checks []Check, ok, cancelled bool) {
	every := e.Poll
	if every <= 0 {
		every = 2 * time.Second
	}
	deadline := time.Now().Add(limit)
	again := time.Now().Add(reloadAgain)
	for {
		checks, ok = e.look(ts, leaf, chain, base, returning)
		if ok || !time.Now().Add(every).Before(deadline) {
			return checks, ok, false
		}
		select {
		case <-e.ctx().Done():
			return checks, false, true
		case <-time.After(every):
		}
		if e.Reload != nil && time.Now().After(again) { // the signal can be lost while the service is busy; repeating it is harmless
			e.Reload()
			again = time.Now().Add(reloadAgain)
		}
	}
}

func (e *Engine) look(ts []Target, leaf, chain string, base map[string]bool, returning bool) ([]Check, bool) {
	out, all := []Check{}, true
	for _, t := range ts {
		c := Check{Protocol: t.Protocol, Family: t.Family}
		switch {
		case t.Addr == "":
			c.OK, c.Result = true, "not_present"
		case t.Protocol == "dns":
			switch err := e.plain(t.Addr); {
			case err == nil:
				c.OK, c.Result = true, "answers"
			case !base[key(t)]:
				c.OK, c.Result = true, "was_not_answering_before"
			default:
				c.Result = "no_valid_answer"
			}
		default:
			l, ch, err := e.probe(t, 5*time.Second)
			switch {
			case err != nil && returning && !base[key(t)]:
				c.OK, c.Result = true, "was_not_answering_before"
			case err != nil:
				c.Result = "no_valid_answer"
			case l != leaf || ch != chain:
				c.Result = "other_certificate"
			default:
				c.OK, c.Result = true, "served"
			}
		}
		all = all && c.OK
		out = append(out, c)
	}
	return out, all
}

const reloadAgain = 20 * time.Second

// announce makes the running services take the generation that is live now.
func (e *Engine) announce(ts []Target) string {
	if e.Reload != nil {
		e.Reload()
	}
	return e.pushGateway(ts)
}

// pushGateway hands the live generation to a running DoH gateway. The push is explicit even when the leaf is unchanged, because the
// gateway reports only its leaf and a changed chain would otherwise go unnoticed.
func (e *Engine) pushGateway(ts []Target) string {
	used := false
	for _, t := range ts {
		used = used || t.Protocol == dnsprobe.DoH
	}
	if !used || e.GatewaySocket == "" {
		return ""
	}
	g, err := e.Store.Live()
	if err != nil {
		return ReasonStore
	}
	c, e1 := os.ReadFile(g.CertPath())
	k, e2 := os.ReadFile(g.KeyPath())
	if e1 != nil || e2 != nil {
		return ReasonStore
	}
	res, err := dohgw.Push(e.ctx(), e.GatewaySocket, c, k)
	if err != nil && res.Reason != "" {
		return ReasonGateway
	}
	return "" // an unreachable gateway loads the live generation when it starts; the verification decides
}

// Status describes the last delivery, what is live now and the mirror.
func (e *Engine) Status() Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	r := e.load()
	st := r.Status
	st.Authorized = e.allowed()
	if g, err := e.Store.Live(); err == nil {
		st.Live = &LiveInfo{LeafFingerprint: g.Info.Fingerprint, ChainFingerprint: g.Info.ChainFP, NotAfter: g.Info.NotAfter, Managed: g.Managed}
	}
	if e.Mirror != nil {
		if changed := e.Mirror.inspect(&r.Mirror); changed {
			_ = e.save()
		}
		st.Mirror = e.Mirror.status(&r.Mirror)
	}
	return st
}

func (e *Engine) applyMirror() {
	if e.Mirror == nil {
		return
	}
	g, err := e.Store.Live()
	if err != nil {
		return
	}
	c, e1 := os.ReadFile(g.CertPath())
	k, e2 := os.ReadFile(g.KeyPath())
	if e1 != nil || e2 != nil {
		return
	}
	e.mu.Lock()
	r := e.load()
	req := r.MirrorReq
	if req == nil {
		e.mu.Unlock()
		return
	}
	e.Mirror.apply(&r.Mirror, *req, c, k, g.Info.Fingerprint, func() error { return e.save() }, func(path string) string {
		return accessReason(e.accessOf(path, "mirror_key"))
	})
	state := r.Mirror.State
	_ = e.save()
	e.mu.Unlock()
	if req.Enabled {
		e.logf("mirror: %s", state)
	}
}

// accessOf measures the key file as the users that matter: Unbound must never read the public certificate's key; the user AdGuard Home
// runs as must be able to.
func (e *Engine) accessOf(path, file string) []Access {
	if e.ReadableBy == nil {
		return nil
	}
	out := []Access{}
	r := e.ReadableBy("unbound", path)
	out = append(out, Access{User: "unbound", File: file, Expected: "not_readable", Result: r, OK: r != "readable"})
	if e.ServiceUser != nil {
		if u := e.ServiceUser(); u != "" && u != "root" {
			r := e.ReadableBy(u, path)
			out = append(out, Access{User: u, File: file, Expected: "readable", Result: r, OK: r == "readable" || r == "not_measured"})
		}
	}
	return out
}

func accessReason(as []Access) string {
	for _, a := range as {
		if !a.OK {
			if a.Expected == "not_readable" {
				return ReasonKeyExposed
			}
			return ReasonServiceCannot
		}
	}
	return ""
}

// writeAtomic writes a file through a synced temporary in the same directory.
func writeAtomic(path string, b []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".aa-tmp-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, e1 := f.Write(b)
	e2 := f.Chmod(mode)
	e3 := f.Sync()
	e4 := f.Close()
	if err := errors.Join(e1, e2, e3, e4); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
