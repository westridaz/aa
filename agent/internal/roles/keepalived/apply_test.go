package keepalived

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	v4VS  = "UDP 192.0.2.53:53"
	v4RS  = "192.0.2.11:53"
	v6VS  = "UDP [2001:db8:0:1::53]:53"
	v6RS  = "[2001:db8:0:1::11]:53"
	algoR = `"algo":"wlc"`
)

func algoRR(e *txnEnv) *Spec { return e.spec(algoR, `"algo":"rr"`) }
func dropB2(e *txnEnv) *Spec {
	return e.spec(`,{"name":"dns-b-2","address":"192.0.2.12","address6":"2001:db8:0:1::12","port":53,"weight":2}`, ``)
}
func priority110(e *txnEnv) *Spec { return e.spec(`"priority":100`, `"priority":110`) }
func rejectRR(c string) bool      { return strings.Contains(c, "lvs_sched rr") }

func mutating(calls []string) []string {
	var out []string
	for _, c := range calls {
		if strings.HasPrefix(c, "systemctl reload") || strings.HasPrefix(c, "systemctl restart") ||
			strings.HasPrefix(c, "systemctl enable") || strings.HasPrefix(c, "systemctl stop") {
			out = append(out, c)
		}
	}
	return out
}

// ---- first install, identical, start ------------------------------------------

func TestInitialInstallStartsWithoutARestartAndCommits(t *testing.T) {
	e := newTxnEnv(t)
	e.must(e.spec())
	if got := mutating(e.sys.Calls); len(got) != 1 || got[0] != "systemctl enable --now keepalived" {
		t.Fatalf("first install must only enable and start: %v", got)
	}
	if e.lkg() != e.active() || e.active() == "" || e.journal() != "" {
		t.Fatal("the verified file must be the last known good and the journal closed")
	}
	if n := len(e.sys.kernel); n != 4 {
		t.Fatalf("%d virtual services programmed, want 4", n)
	}
	if st := e.role.txnStatus(); st == nil || st.Result != "verified" || st.Class != "start" {
		t.Fatalf("status %+v", st)
	}
	e.noCandidates()
}

// 1
func TestIdenticalConfigurationCausesNoReloadNoRestartNoValidation(t *testing.T) {
	e := newTxnEnv(t)
	e.must(e.spec())
	before := e.active()
	e.sys.resetCalls()
	for i := 0; i < 5; i++ {
		e.must(e.spec())
	}
	if got := mutating(e.sys.Calls); len(got) != 0 {
		t.Fatalf("an unchanged configuration caused %v", got)
	}
	if e.sys.called("keepalived --use-file") != 0 {
		t.Fatal("an unchanged configuration was validated again")
	}
	if e.active() != before || e.role.txnStatus().Result != "unchanged" {
		t.Fatal("state changed")
	}
}

func TestIdenticalConfigurationWithKeepalivedStoppedStartsIt(t *testing.T) {
	e := newTxnEnv(t)
	e.must(e.spec())
	e.sys.active = false
	e.sys.resetCalls()
	e.must(e.spec())
	if got := mutating(e.sys.Calls); len(got) != 1 || got[0] != "systemctl enable --now keepalived" {
		t.Fatalf("%v", got)
	}
}

// ---- candidate validation --------------------------------------------------------

// 2
func TestInvalidCandidateIsRejectedBeforeTheActiveFileIsReplaced(t *testing.T) {
	e := newTxnEnv(t)
	e.must(e.spec())
	good := e.active()
	e.sys.reject = rejectRR
	e.sys.resetCalls()
	err := e.converge(algoRR(e))
	if err == nil || !strings.Contains(err.Error(), "rejected") || !strings.Contains(err.Error(), "was not changed") {
		t.Fatalf("got %v", err)
	}
	if e.active() != good {
		t.Fatal("the active configuration was replaced by a candidate keepalived rejected")
	}
	if got := mutating(e.sys.Calls); len(got) != 0 {
		t.Fatalf("a rejected candidate caused %v", got)
	}
	if e.journal() != "" {
		t.Fatal("a rejected candidate left a journal")
	}
	e.noCandidates()
	if st := e.role.txnStatus(); st.Result != "rejected" || st.Failures != 1 {
		t.Fatalf("%+v", st)
	}
}

// 3
func TestValidationTimeoutRefusesToApply(t *testing.T) {
	e := newTxnEnv(t)
	e.must(e.spec())
	good := e.active()
	e.sys.hangValidate = true
	e.role.ValidateTimeout = 50 * time.Millisecond
	start := time.Now()
	err := e.converge(algoRR(e))
	if err == nil || !errors.Is(err, errValidationUnavailable) || !strings.Contains(err.Error(), "did not finish") {
		t.Fatalf("got %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("the validation was not bounded")
	}
	if e.active() != good {
		t.Fatal("applied without validation")
	}
	e.noCandidates()
}

// 4
func TestMissingValidationExecutableRefusesToApply(t *testing.T) {
	e := newTxnEnv(t)
	e.must(e.spec())
	good := e.active()
	e.sys.mu.Lock()
	e.sys.programs["keepalived"] = false
	e.sys.mu.Unlock()
	s := algoRR(e)
	e.role.txMu.Lock()
	err := e.role.applyConfig(context.Background(), s, Render(s, gIface), func(string, string) {})
	e.role.txMu.Unlock()
	if !errors.Is(err, errValidationUnavailable) || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("got %v", err)
	}
	if e.active() != good {
		t.Fatal("applied without a validator")
	}
}

// 5
func TestUnsupportedValidationOptionRefusesToApplyAndSaysWhy(t *testing.T) {
	e := newTxnEnv(t)
	e.must(e.spec())
	good := e.active()
	e.sys.unsupported = true
	err := e.converge(algoRR(e))
	if !errors.Is(err, errValidationUnsupported) || !strings.Contains(err.Error(), "old keepalived") {
		t.Fatalf("got %v", err)
	}
	if e.active() != good || len(mutating(e.sys.Calls[len(e.sys.Calls)-3:])) != 0 {
		t.Fatal("applied without validating")
	}
}

// 6
func TestCandidateFileIsPrivateAndValidatorOutputIsRedacted(t *testing.T) {
	e := newTxnEnv(t)
	e.must(e.spec())
	var seen os.FileInfo
	var seenName string
	e.sys.onCall = func(name string, args []string) {
		if name != "keepalived" {
			return
		}
		m, _ := filepath.Glob(filepath.Join(filepath.Dir(e.sys.confPath), ".candidate-*"))
		if len(m) == 1 {
			seenName = m[0]
			seen, _ = os.Stat(m[0])
		}
	}
	e.sys.reject = rejectRR
	err := e.converge(algoRR(e))
	if seen == nil {
		t.Fatal("the candidate file was not where the validator was pointed")
	}
	if seen.Mode().Perm() != 0o600 && seen.Mode().Perm() != e.activeMode() {
		t.Fatalf("candidate mode %v", seen.Mode().Perm())
	}
	if filepath.Dir(seenName) != filepath.Dir(e.sys.confPath) {
		t.Fatal("the candidate must be on the same filesystem as the active file")
	}
	for _, leak := range []string{"8charsMx", seenName} {
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("the error leaks %q: %v", leak, err)
		}
	}
	if !strings.Contains(err.Error(), "***") || !strings.Contains(err.Error(), "<candidate>") {
		t.Fatalf("expected a masked, anonymised message: %v", err)
	}
	// The journal and status never carry the password either.
	for _, p := range []string{e.role.journalPath(), e.role.failedPath()} {
		if raw, _ := os.ReadFile(p); strings.Contains(string(raw), "8charsMx") {
			t.Fatalf("%s leaks the password", p)
		}
	}
	e.noCandidates()
}

func (e *txnEnv) activeMode() os.FileMode {
	st, err := os.Stat(e.sys.confPath)
	if err != nil {
		return 0
	}
	return st.Mode().Perm()
}

// 7
func TestReplacementIsAtomicAndKeepsTheFileMode(t *testing.T) {
	e := newTxnEnv(t)
	e.must(e.spec())
	if err := os.Chmod(e.sys.confPath, 0o640); err != nil {
		t.Fatal(err)
	}
	old := e.active()
	var during string
	e.sys.onCall = func(name string, args []string) {
		if name == "keepalived" && len(args) > 0 && args[len(args)-1] == "--config-test" {
			during = e.active() // while the candidate is being validated
		}
	}
	e.must(algoRR(e))
	if during != old {
		t.Fatal("the active file changed before validation finished")
	}
	if e.active() == old || e.activeMode() != 0o640 {
		t.Fatalf("replacement failed or lost the mode: %v", e.activeMode())
	}
	e.noCandidates()
	// No intermediate state is ever visible: the file is always the old or the new text.
	if !strings.Contains(e.active(), "lvs_sched rr") || strings.Contains(e.active(), "lvs_sched wlc") {
		t.Fatal("the file is neither entirely old nor entirely new")
	}
}

// ---- classification and application ---------------------------------------------

// 8
func TestServiceOnlyChangeIsAValidatedReload(t *testing.T) {
	e := newTxnEnv(t)
	e.must(e.spec())
	e.sys.resetCalls()
	e.must(algoRR(e))
	if got := mutating(e.sys.Calls); len(got) != 1 || got[0] != "systemctl reload keepalived" {
		t.Fatalf("%v", got)
	}
	if e.sys.called("keepalived --use-file") != 1 {
		t.Fatal("the candidate was not validated exactly once")
	}
	if st := e.role.txnStatus(); st.Class != "reload" || !strings.Contains(st.Detail, "parameters changed") {
		t.Fatalf("%+v", st)
	}
	if e.lkg() != e.active() {
		t.Fatal("not committed")
	}
}

// 9
func TestBackendMembershipChangeIsAValidatedReload(t *testing.T) {
	e := newTxnEnv(t)
	e.must(e.spec())
	e.sys.resetCalls()
	e.must(dropB2(e))
	if got := mutating(e.sys.Calls); len(got) != 1 || got[0] != "systemctl reload keepalived" {
		t.Fatalf("%v", got)
	}
	if st := e.role.txnStatus(); st.Class != "reload" || !strings.Contains(st.Detail, "real servers changed") {
		t.Fatalf("%+v", st)
	}
	if _, ok := e.sys.kernel[v4VS].dests["192.0.2.12:53"]; ok {
		t.Fatal("the removed backend is still programmed")
	}
	// ...and adding it back is a reload too.
	e.sys.resetCalls()
	e.must(e.spec())
	if got := mutating(e.sys.Calls); len(got) != 1 || got[0] != "systemctl reload keepalived" {
		t.Fatalf("%v", got)
	}
}

// 10
func TestVRRPChangeIsAnExplicitlyClassifiedRestart(t *testing.T) {
	e := newTxnEnv(t)
	e.must(e.spec())
	e.sys.resetCalls()
	e.must(priority110(e))
	if got := mutating(e.sys.Calls); len(got) != 1 || got[0] != "systemctl restart keepalived" {
		t.Fatalf("%v", got)
	}
	if st := e.role.txnStatus(); st.Class != "restart" || !strings.Contains(st.Detail, "global or VRRP") {
		t.Fatalf("%+v", st)
	}
}

func TestClassification(t *testing.T) {
	e := newTxnEnv(t)
	render := func(s *Spec) string { return Render(s, gIface) }
	base := render(e.spec())
	cases := []struct {
		name string
		cand string
		want changeKind
	}{
		{"identical", base, changeIdentical},
		{"scheduler", render(algoRR(e)), changeReload},
		{"membership", render(dropB2(e)), changeReload},
		{"priority", render(priority110(e)), changeRestart},
		{"vrrp password", render(e.spec(`"auth_pass":"8charsMx"`, `"auth_pass":"8charsM2"`)), changeRestart},
		{"track script", render(e.spec(`"check_dns":""`, `"check_dns":"127.0.0.1:53"`)), changeRestart},
	}
	for _, c := range cases {
		got, err := classify(&base, c.cand)
		if err != nil || got.Kind != c.want {
			t.Fatalf("%s: %+v %v, want %s", c.name, got, err, c.want)
		}
	}
	if got, _ := classify(nil, base); got.Kind != changeStart {
		t.Fatalf("no active file: %+v", got)
	}
	// Service versus membership detail.
	if c, _ := classify(&base, render(algoRR(e))); !c.Service || c.Members {
		t.Fatalf("%+v", c)
	}
	if c, _ := classify(&base, render(dropB2(e))); !c.Members {
		t.Fatalf("%+v", c)
	}
	// Ambiguous input is refused, never guessed.
	for _, bad := range []string{"virtual_server 192.0.2.53 53 {\n  protocol UDP\n", "}\n", "virtual_server x y z {\n}\n"} {
		if _, err := classify(&base, bad); err == nil {
			t.Fatalf("%q was classified", bad)
		}
		if _, err := classify(&bad, base); err == nil {
			t.Fatalf("an ambiguous active file %q was classified", bad)
		}
	}
}

func TestAmbiguousActiveConfigurationIsNeverTouched(t *testing.T) {
	e := newTxnEnv(t)
	e.must(e.spec())
	broken := "vrrp_instance X {\n  virtual_server 1 2 {\n"
	if err := os.WriteFile(e.sys.confPath, []byte(broken), 0o600); err != nil {
		t.Fatal(err)
	}
	e.sys.resetCalls()
	err := e.converge(algoRR(e))
	if err == nil || !strings.Contains(err.Error(), "cannot be classified") {
		t.Fatalf("got %v", err)
	}
	if e.active() != broken || len(mutating(e.sys.Calls)) != 0 {
		t.Fatal("an unclassifiable change was applied")
	}
}

// ---- failures and rollback ---------------------------------------------------------

// 11 and 13
func TestReloadFailureIsRolledBackWithoutAnUnrequestedRestart(t *testing.T) {
	e := newTxnEnv(t)
	e.must(e.spec())
	old := e.active()
	e.sys.reloadFails = 1
	e.sys.resetCalls()
	err := e.converge(algoRR(e))
	if err == nil || !strings.Contains(err.Error(), "rolled back") || strings.Contains(err.Error(), "CRITICAL") {
		t.Fatalf("got %v", err)
	}
	if e.active() != old || e.lkg() != old {
		t.Fatal("the last known good was not restored")
	}
	if got := mutating(e.sys.Calls); len(got) != 2 || got[0] != "systemctl reload keepalived" || got[1] != "systemctl reload keepalived" {
		t.Fatalf("a failed reload must be rolled back with a reload and never replaced by a restart: %v", got)
	}
	if e.journal() != "" || e.role.txnStatus().Result != "rolled_back" {
		t.Fatalf("journal %q status %+v", e.journal(), e.role.txnStatus())
	}
	e.noCandidates()
}

func TestRollbackEscalatesToARestartOnlyAfterTheFileIsRestoredAndSaysSo(t *testing.T) {
	e := newTxnEnv(t)
	e.must(e.spec())
	old := e.active()
	e.sys.reloadFails = -1
	var atRestart string
	e.sys.onCall = func(name string, args []string) {
		if name == "systemctl" && args[0] == "restart" {
			atRestart = e.active()
		}
	}
	err := e.converge(algoRR(e))
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("got %v", err)
	}
	if atRestart != old {
		t.Fatal("the restart ran against a file that was not the last known good")
	}
	if e.sys.called("systemctl restart") != 1 {
		t.Fatal("expected exactly one escalated restart during rollback")
	}
}

// 12
func TestRuntimeVerificationFailureIsBoundedAndRolledBack(t *testing.T) {
	e := newTxnEnv(t)
	e.must(e.spec())
	old := e.active()
	e.sys.kernelIgnores = true // keepalived accepts the reload but the table never changes
	start := e.clock()
	err := e.converge(algoRR(e))
	if err == nil || !strings.Contains(err.Error(), "runtime verification failed") || !strings.Contains(err.Error(), "scheduler") {
		t.Fatalf("got %v", err)
	}
	if waited := e.clock().Sub(start); waited < e.role.VerifyTimeout || waited > e.role.VerifyTimeout+2*e.role.VerifyInterval {
		t.Fatalf("verification waited %v, want about %v", waited, e.role.VerifyTimeout)
	}
	if e.active() != old || e.lkg() != old {
		t.Fatal("an unverified configuration became the last known good or stayed active")
	}
}

func TestAsynchronousReloadIsAwaitedWithinTheBound(t *testing.T) {
	e := newTxnEnv(t)
	e.must(e.spec())
	e.sys.kernelDelay = 3
	start := e.clock()
	e.must(algoRR(e))
	waited := e.clock().Sub(start)
	if waited == 0 || waited >= e.role.VerifyTimeout {
		t.Fatalf("waited %v", waited)
	}
	if e.lkg() != e.active() {
		t.Fatal("not committed after the table caught up")
	}
}

// 14
func TestFailedRollbackIsACriticalErrorAndNeverConvergence(t *testing.T) {
	e := newTxnEnv(t)
	e.must(e.spec())
	e.sys.reloadFails, e.sys.restartFails = -1, -1
	err := e.converge(algoRR(e))
	if err == nil || !strings.Contains(err.Error(), "CRITICAL") || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("got %v", err)
	}
	if st := e.role.txnStatus(); st.Result != "rollback_failed" {
		t.Fatalf("%+v", st)
	}
	if !strings.Contains(e.journal(), `"phase":"rollback_failed"`) {
		t.Fatalf("the journal must record the unresolved rollback: %q", e.journal())
	}
	// The next reconcile retries the recovery first, and succeeds once the host works again.
	e.sys.reloadFails, e.sys.restartFails = 0, 0
	err = e.converge(algoRR(e))
	if e.journal() != "" {
		t.Fatalf("recovery did not close the journal: %q (%v)", e.journal(), err)
	}
	if e.active() != e.lkg() {
		t.Fatal("recovery did not restore the last known good")
	}
	if err == nil {
		t.Fatal("the failed candidate must not be reported as converged by the recovery")
	}
}

// 15 and 16
func TestAgentRestartAtEveryPointOfATransaction(t *testing.T) {
	type crash struct {
		name, match, phase string
	}
	for _, c := range []crash{
		{"during validation", "keepalived", ""},
		{"after the file was replaced", "reload", `"phase":"replaced"`},
		{"after the apply, before verification", "ipvsadm", `"phase":"applied"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newTxnEnv(t)
			e.must(e.spec())
			old := e.active()
			crashed := false
			e.sys.onCall = func(name string, args []string) {
				hit := (c.match == "keepalived" && name == "keepalived" && len(args) > 1 && args[len(args)-1] == "--config-test") ||
					(c.match == "reload" && name == "systemctl" && args[0] == "reload") ||
					(c.match == "ipvsadm" && name == "ipvsadm" && len(args) > 0 && args[0] == "-Ln")
				if hit && !crashed {
					crashed = true
					panic("agent killed")
				}
			}
			func() {
				defer func() { _ = recover() }()
				_ = e.converge(algoRR(e))
			}()
			if !crashed {
				t.Fatal("the crash point was not reached")
			}
			if c.phase != "" && !strings.Contains(e.journal(), c.phase) {
				t.Fatalf("journal at the crash: %q, want %s", e.journal(), c.phase)
			}
			// A new agent process finds the same files and the same host.
			e.sys.onCall = nil
			e.role = e.newRole()
			e.sys.resetCalls()
			// 16: the desired spec is the previous one again: the last known good is
			// recovered and nothing else changes.
			if err := e.converge(e.spec()); err != nil {
				t.Fatalf("recovery: %v", err)
			}
			if e.active() != old || e.journal() != "" {
				t.Fatalf("recovery left active==old %v, journal %q", e.active() == old, e.journal())
			}
			e.noCandidates()
			// And the interrupted change can then be applied normally.
			e.must(algoRR(e))
			if !strings.Contains(e.active(), "lvs_sched rr") || e.lkg() != e.active() {
				t.Fatal("the change was not applied after recovery")
			}
		})
	}
}

func TestRecoveryAfterACrashAppliesTheNewerSpecDirectly(t *testing.T) {
	e := newTxnEnv(t)
	e.must(e.spec())
	crashed := false
	e.sys.onCall = func(name string, args []string) {
		if name == "systemctl" && args[0] == "reload" && !crashed {
			crashed = true
			panic("power loss")
		}
	}
	func() { defer func() { _ = recover() }(); _ = e.converge(algoRR(e)) }()
	e.sys.onCall = nil
	e.role = e.newRole()
	e.must(dropB2(e)) // a different, newer spec
	if strings.Contains(e.active(), "lvs_sched rr") || strings.Contains(e.active(), "192.0.2.12") {
		t.Fatal("the crashed candidate leaked into the newer configuration")
	}
	if e.lkg() != e.active() || e.journal() != "" {
		t.Fatal("not committed")
	}
}

func TestADamagedLastKnownGoodIsNeverUsedAsARollbackTarget(t *testing.T) {
	e := newTxnEnv(t)
	e.must(e.spec())
	old := e.active()
	if err := os.WriteFile(e.role.lkgPath(), []byte("not the file that was verified"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.sys.reloadFails = 1
	if err := e.converge(algoRR(e)); err == nil {
		t.Fatal("expected failure")
	}
	if e.active() != old {
		t.Fatal("rolled back to a damaged file instead of the saved previous configuration")
	}
}

// ---- concurrency ------------------------------------------------------------------------

// 17
func TestConcurrentReconciliationDrainsAndUpdatesAreSerialised(t *testing.T) {
	e := newTxnEnv(t)
	e.must(e.spec())
	gate := make(chan struct{})
	entered := make(chan struct{}, 8)
	var once sync.Once
	e.sys.onCall = func(name string, args []string) {
		if name == "keepalived" && len(args) > 0 && args[len(args)-1] == "--config-test" {
			once.Do(func() { entered <- struct{}{}; <-gate })
		}
	}
	var wg sync.WaitGroup
	var errs [3]error
	s1, s2 := algoRR(e), dropB2(e)
	wg.Add(1)
	go func() { defer wg.Done(); errs[0] = e.converge(s1) }()
	<-entered // the first transaction is inside its validation
	e.sys.resetCalls()
	wg.Add(2)
	go func() { defer wg.Done(); errs[1] = e.converge(s2) }()
	go func() { defer wg.Done(); errs[2] = e.role.SetDrained(context.Background(), e.spec(), "dns-a-1", true) }()
	time.Sleep(100 * time.Millisecond)
	if calls := e.sys.snapshot(); len(calls) != 0 {
		t.Fatalf("%d commands ran while another transaction was in progress: %v", len(calls), calls)
	}
	close(gate)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("operation %d failed: %v", i, err)
		}
	}
	// The final state is the last transaction's, complete and verified.
	if e.lkg() != e.active() || e.journal() != "" {
		t.Fatal("the last transaction did not complete cleanly")
	}
	e.noCandidates()
}

// ---- no storms ---------------------------------------------------------------------------

// 21
func TestRepeatedInvalidSpecIsValidatedOncePerBackoffWindow(t *testing.T) {
	e := newTxnEnv(t)
	e.must(e.spec())
	e.sys.reject = rejectRR
	bad := algoRR(e)
	e.sys.resetCalls()
	for i := 0; i < 20; i++ {
		if err := e.converge(bad); err == nil {
			t.Fatal("expected a failure")
		}
	}
	if n := e.sys.called("keepalived --use-file"); n != 1 {
		t.Fatalf("an invalid spec was validated %d times in one window, want 1", n)
	}
	if len(mutating(e.sys.Calls)) != 0 {
		t.Fatal("an invalid spec caused a service operation")
	}
	err := e.converge(bad)
	if err == nil || !strings.Contains(err.Error(), "not retrying until") {
		t.Fatalf("the cached refusal must say when it will retry: %v", err)
	}
	// 1 minute, then 2, then 4: the window doubles.
	e.advance(61 * time.Second)
	_ = e.converge(bad)
	if n := e.sys.called("keepalived --use-file"); n != 2 {
		t.Fatalf("after the first window: %d validations, want 2", n)
	}
	e.advance(61 * time.Second)
	_ = e.converge(bad)
	if n := e.sys.called("keepalived --use-file"); n != 2 {
		t.Fatalf("the second window is longer than the first: %d validations", n)
	}
	e.advance(60 * time.Second)
	_ = e.converge(bad)
	if n := e.sys.called("keepalived --use-file"); n != 3 {
		t.Fatalf("%d validations", n)
	}
	// A different spec is not held back by the failure of this one.
	e.sys.reject = nil
	e.must(dropB2(e))
}

func TestRepeatedApplyFailureDoesNotReloadOrRestartEveryReconcile(t *testing.T) {
	e := newTxnEnv(t)
	e.must(e.spec())
	e.sys.reloadFails = -1
	bad := algoRR(e)
	_ = e.converge(bad)
	e.sys.resetCalls()
	for i := 0; i < 30; i++ {
		_ = e.converge(bad)
		e.advance(time.Second) // a 30 s reconcile loop for 30 iterations is well inside the window... scaled down
	}
	if got := mutating(e.sys.Calls); len(got) != 0 {
		t.Fatalf("a configuration that just failed was applied again within its backoff window: %v", got)
	}
	// Recovery: the host works, the window passes, the same spec now applies.
	e.sys.reloadFails = 0
	e.advance(2 * time.Minute)
	e.must(bad)
	if !strings.Contains(e.active(), "lvs_sched rr") {
		t.Fatal("never retried")
	}
}

// ---- drains and standby ---------------------------------------------------------------------

// 19
func TestAdministrativeDrainsSurviveReloadAndRollback(t *testing.T) {
	e := newTxnEnv(t)
	s := e.spec()
	e.must(s)
	if err := e.role.SetDrained(context.Background(), s, "dns-a-1", true); err != nil {
		t.Fatal(err)
	}
	check := func(when string) {
		t.Helper()
		for _, c := range [][2]string{{v4VS, v4RS}, {v6VS, v6RS}, {"TCP 192.0.2.53:53", v4RS}, {"TCP [2001:db8:0:1::53]:53", v6RS}} {
			if w := e.weight(c[0], c[1]); w != 0 {
				t.Fatalf("%s: %s -> %s has weight %d, want 0 (drained)", when, c[0], c[1], w)
			}
		}
		if w := e.weight(v4VS, "192.0.2.12:53"); w == 0 {
			t.Fatalf("%s: the other backend was drained", when)
		}
	}
	e.must(algoRR(e)) // reload: the model resets every weight, the transaction must put the drain back
	check("after a reload")
	e.sys.reloadFails = 1
	if err := e.converge(e.spec()); err == nil { // back to wlc, fails, rolls back
		t.Fatal("expected a failed reload")
	}
	check("after a rollback")
	// The drain is still persisted for the next agent process.
	if raw, _ := os.ReadFile(e.role.drainedPath()); !strings.Contains(string(raw), "dns-a-1") {
		t.Fatal("the drain is not persisted")
	}
	// A reload with a drained backend that is also removed from the spec is simply not verified for it.
	e.must(dropB2(e))
	if w := e.weight(v4VS, v4RS); w != 0 {
		t.Fatalf("after a membership change the drained backend has weight %d", w)
	}
	if _, ok := e.sys.kernel[v4VS].dests["192.0.2.12:53"]; ok {
		t.Fatal("the removed backend is still programmed")
	}
}

// 20
func TestStandbyIsNotForcedToMasterAndAnOwnedVIPMustSurviveAReload(t *testing.T) {
	// A standby (does not own the VIPs) reloads without anything that would promote it.
	e := newTxnEnv(t)
	e.owner.Store(false)
	e.must(e.spec())
	e.sys.resetCalls()
	e.must(algoRR(e))
	for _, c := range e.sys.Calls {
		if strings.HasPrefix(c, "ip ") || strings.Contains(c, "kill") || strings.Contains(c, "USR") || strings.Contains(c, "priority") {
			t.Fatalf("a command that could change VRRP ownership ran on a standby: %s", c)
		}
	}
	if got := mutating(e.sys.Calls); len(got) != 1 || got[0] != "systemctl reload keepalived" {
		t.Fatalf("%v", got)
	}

	// An owner that loses the VIP across a reload fails verification and is rolled back.
	o := newTxnEnv(t)
	o.must(o.spec())
	old := o.active()
	o.sys.onCall = func(name string, args []string) {
		if name == "systemctl" && args[0] == "reload" {
			o.owner.Store(false)
		}
	}
	err := o.converge(algoRR(o))
	if err == nil || !strings.Contains(err.Error(), "no longer does") {
		t.Fatalf("got %v", err)
	}
	if o.active() != old {
		t.Fatal("not rolled back")
	}
}

func TestStatusReportsEachTransactionOutcomeDistinctly(t *testing.T) {
	e := newTxnEnv(t)
	if e.role.txnStatus() != nil {
		t.Fatal("a status before any transaction")
	}
	results := func() string { return e.role.txnStatus().Result }
	e.must(e.spec())
	if results() != "verified" {
		t.Fatal(results())
	}
	e.must(e.spec())
	if results() != "unchanged" {
		t.Fatal(results())
	}
	e.sys.reject = rejectRR
	_ = e.converge(algoRR(e))
	if results() != "rejected" {
		t.Fatal(results())
	}
	e.sys.reject = nil
	e.sys.reloadFails = 1
	e.advance(time.Hour)
	_ = e.converge(algoRR(e))
	if results() != "rolled_back" {
		t.Fatal(results())
	}
	e.sys.reloadFails, e.sys.restartFails = -1, -1
	e.advance(time.Hour)
	_ = e.converge(dropB2(e))
	if results() != "rollback_failed" {
		t.Fatal(results())
	}
	out, err := e.role.Status(context.Background(), e.spec(), rolesCommon())
	if err != nil {
		t.Fatal(err)
	}
	if out.(map[string]any)["config_transaction"] == nil {
		t.Fatal("the transaction state is missing from the status")
	}
}

// 22
func TestEncryptedServicesRemainRefusedByTheTransactionPath(t *testing.T) {
	if encryptedKindsAvailable {
		t.Fatal("the production lock is open")
	}
	err := decodeErr(t, explicitSpec(`[{"id":"dot","kind":"dot","proto":"tcp","port":853,"tls_name":"dns-test.example.test"}]`))
	if err == nil {
		t.Fatal("an encrypted service reached the apply path")
	}
	e := newTxnEnv(t)
	e.must(e.spec())
	if e.sys.called("keepalived --use-file") == 0 {
		t.Fatal("plain DNS must still be applied through validation")
	}
}
