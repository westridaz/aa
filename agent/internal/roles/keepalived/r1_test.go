package keepalived

// R1: the encrypted-service gate, durable applied-service state and the
// fail-closed paths. These tests prove the agent's logic against the transaction
// harness; they say nothing about how keepalived or the kernel behave live.

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"adguard-admin/agent/internal/capabilities"
)

const plainTwo = `[{"id":"dns-udp","kind":"dns","proto":"udp","port":53},{"id":"dns-tcp","kind":"dns","proto":"tcp","port":53}]`
const withDoT = `[{"id":"dns-udp","kind":"dns","proto":"udp","port":53},{"id":"dns-tcp","kind":"dns","proto":"tcp","port":53},{"id":"dot","kind":"dot","proto":"tcp","port":853,"tls_name":"dns-test.example.test"}]`

func (e *txnEnv) explicit(services string) *Spec {
	e.t.Helper()
	return decodeGolden(e.t, explicitSpec(services))
}

func appliedOf(t *testing.T, r *Role, s *Spec) ([]string, map[string]any) {
	t.Helper()
	out, err := r.Status(context.Background(), s, rolesCommon())
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	v, _ := m["service_verification"].(map[string]any)
	return m["applied_services"].([]string), v
}

// ---- rendering: the gate exists only where an encrypted service does ----------

func TestGateIsRenderedOnlyForEnabledEncryptedServices(t *testing.T) {
	unlockEncrypted(t)
	legacy := Render(decodeGolden(t, goldenSpecs[3].spec), gIface)
	plain := Render(decodeGolden(t, explicitSpec(plainTwo)), gIface)
	for name, conf := range map[string]string{"legacy": legacy, "plain explicit": plain} {
		if strings.Contains(conf, gateScript) || strings.Contains(conf, requiresHeader) {
			t.Fatalf("%s zone gained the gate:\n%s", name, conf)
		}
	}
	enc := Render(decodeGolden(t, explicitSpec(withDoT)), gIface)
	if strings.Count(enc, "vrrp_script "+gateScript) != 1 || strings.Count(enc, "    "+gateScript+"\n") != 2 {
		t.Fatalf("both VRRP instances must track the gate:\n%s", enc)
	}
	if !strings.Contains(enc, requiresHeader+" ipvs.dot-probe.v1 ipvs.services.v1\n") {
		t.Fatalf("the requirement header is missing:\n%s", enc)
	}
	if !strings.Contains(enc, "script \""+ProbeBinary+" verify-services\"") || !strings.Contains(enc, "init_fail") || strings.Contains(enc, "weight -") {
		t.Fatalf("the check script is wrong:\n%s", enc)
	}
	// A disabled encrypted service is not a requirement.
	off := strings.Replace(withDoT, `"id":"dot",`, `"id":"dot","enabled":false,`, 1)
	if c := Render(decodeGolden(t, explicitSpec(off)), gIface); strings.Contains(c, gateScript) {
		t.Fatal("a disabled encrypted service gated the zone")
	}
}

func TestGateCoexistsWithTheDNSCheck(t *testing.T) {
	unlockEncrypted(t)
	raw := strings.Replace(explicitSpec(withDoT), `"check_dns":""`, `"check_dns":"192.0.2.10:53"`, 1)
	conf := Render(decodeGolden(t, raw), gIface)
	if !strings.Contains(conf, "track_script {\n    chk_dns\n    chk_services\n  }") {
		t.Fatalf("both checks must be tracked:\n%s", conf)
	}
}

// ---- the check script: the reason an older agent cannot be MASTER wrongly -----

func listingFor(conf string) string {
	var b strings.Builder
	for k := range buildKernel(conf) {
		f := strings.SplitN(k, " ", 2)
		b.WriteString(f[0] + "  " + f[1] + " wlc\n")
	}
	return b.String()
}

func TestVerifyServicesPassesOnlyWhenEverythingIsProgrammedAndSupported(t *testing.T) {
	unlockEncrypted(t)
	conf := Render(decodeGolden(t, explicitSpec(withDoT)), gIface)
	all := func(string) bool { return true }
	if p := ServiceProblems(conf, listingFor(conf), all); len(p) != 0 {
		t.Fatalf("a complete host failed: %v", p)
	}
	// One virtual service missing from the kernel.
	lines := strings.Split(strings.TrimSpace(listingFor(conf)), "\n")
	if p := ServiceProblems(conf, strings.Join(lines[1:], "\n"), all); len(p) != 1 || !strings.Contains(p[0], "is not programmed") {
		t.Fatalf("a missing service must fail: %v", p)
	}
	// An empty table fails every service.
	if p := ServiceProblems(conf, "", all); len(p) != len(lines) {
		t.Fatalf("empty table: %v", p)
	}
	// A binary without the capability (an older or downgraded agent) fails even with a full table.
	older := func(c string) bool { return c == capabilities.IPVSServicesV1 }
	if p := ServiceProblems(conf, listingFor(conf), older); len(p) != 1 || !strings.Contains(p[0], capabilities.IPVSDoTProbeV1) {
		t.Fatalf("a binary lacking the bundle must fail: %v", p)
	}
	// An unreadable configuration fails closed.
	if p := ServiceProblems("virtual_server 1.2.3.4 x {", listingFor(conf), all); len(p) == 0 {
		t.Fatal("an unparsable configuration passed")
	}
}

func TestProductionBinaryDoesNotSupportTheBundleWhileTheLockIsClosed(t *testing.T) {
	if capabilitySupported(capabilities.IPVSDoTProbeV1) {
		t.Fatal("the encrypted bundle must not be supported while the lock is closed")
	}
	if !capabilitySupported(capabilities.IPVSServicesV1) {
		t.Fatal("the plain explicit model must stay supported")
	}
	unlockEncrypted(t)
	if !capabilitySupported(capabilities.IPVSDoTProbeV1) {
		t.Fatal("the test unlock must enable it")
	}
}

func TestVerifyServicesCLIRefusesBadArgumentsAndMissingFiles(t *testing.T) {
	if err := VerifyServicesCLI([]string{"--conf"}); err == nil {
		t.Fatal("--conf without a value passed")
	}
	if err := VerifyServicesCLI([]string{"--bogus"}); err == nil {
		t.Fatal("an unknown argument passed")
	}
	if err := VerifyServicesCLI([]string{"--conf", t.TempDir() + "/missing.conf"}); err == nil {
		t.Fatal("a missing configuration passed")
	}
}

// ---- durable applied-service state --------------------------------------------

func TestAppliedServicesSurviveAnAgentRestartOnlyWhileTheRuntimeMatches(t *testing.T) {
	unlockEncrypted(t)
	e := newTxnEnv(t)
	s := e.explicit(withDoT)
	e.must(s)
	got, v := appliedOf(t, e.role, s)
	if strings.Join(got, ",") != "dns-udp,dns-tcp,dot" || v["state"] != "verified" {
		t.Fatalf("applied = %v, %v", got, v)
	}
	raw, _ := os.ReadFile(e.role.lkgMetaPath())
	var meta lkgMeta
	if err := json.Unmarshal(raw, &meta); err != nil || strings.Join(meta.Services, ",") != "dns-udp,dns-tcp,dot" {
		t.Fatalf("the record does not carry the services: %s (%v)", raw, err)
	}

	// The agent restarts: memory is empty, the record and the runtime are not.
	e.role = e.newRole()
	got, v = appliedOf(t, e.role, s)
	if strings.Join(got, ",") != "dns-udp,dns-tcp,dot" || v["state"] != "verified" {
		t.Fatalf("after a restart: %v, %v", got, v)
	}

	// The host reboots and the kernel table is empty: remembered services are not reported.
	e.sys.mu.Lock()
	e.sys.kernel = map[string]*kSvc{}
	e.sys.mu.Unlock()
	e.role = e.newRole()
	got, v = appliedOf(t, e.role, s)
	if len(got) != 0 || v["state"] != "unverified" || !strings.Contains(v["reason"].(string), "runtime does not match") {
		t.Fatalf("after a reboot with an empty table: %v, %v", got, v)
	}
}

func TestAppliedServicesAreNotReportedWhenTheActiveFileIsNotTheLastKnownGood(t *testing.T) {
	unlockEncrypted(t)
	e := newTxnEnv(t)
	s := e.explicit(withDoT)
	e.must(s)
	if err := os.WriteFile(e.sys.confPath, []byte(e.active()+"# edited by hand\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.role = e.newRole()
	got, v := appliedOf(t, e.role, s)
	if len(got) != 0 || !strings.Contains(v["reason"].(string), "not the last known good") {
		t.Fatalf("%v, %v", got, v)
	}
}

func TestNothingIsReportedBeforeAnyVerifiedConfigurationExists(t *testing.T) {
	unlockEncrypted(t)
	e := newTxnEnv(t)
	got, v := appliedOf(t, e.role, e.explicit(withDoT))
	if len(got) != 0 || v != nil {
		t.Fatalf("a fresh host reported %v, %v", got, v)
	}
}

func TestStatusDuringATransactionIsUnverifiedNotRemembered(t *testing.T) {
	unlockEncrypted(t)
	e := newTxnEnv(t)
	s := e.explicit(withDoT)
	e.must(s)
	e.role.txMu.Lock()
	got, v := appliedOf(t, e.role, s)
	e.role.txMu.Unlock()
	if len(got) != 0 || v["state"] != "unverified" {
		t.Fatalf("%v, %v", got, v)
	}
}

// ---- false convergence ---------------------------------------------------------

func TestIdenticalConfigurationIsNotConvergedWhenTheKernelDoesNotMatch(t *testing.T) {
	unlockEncrypted(t)
	e := newTxnEnv(t)
	s := e.explicit(withDoT)
	e.must(s)
	// A reboot or a crash: keepalived reports active, the table is empty and stays empty.
	e.sys.mu.Lock()
	e.sys.kernel = map[string]*kSvc{}
	e.sys.kernelIgnores = true
	e.sys.mu.Unlock()
	e.role = e.newRole()
	err := e.converge(s)
	if err == nil || !strings.Contains(err.Error(), "not reported as applied") {
		t.Fatalf("an unserved configuration was reported converged: %v", err)
	}
	if st := e.role.txnStatus(); st.Result != "unverified" {
		t.Fatalf("%+v", st)
	}
	if got, _ := appliedOf(t, e.role, s); len(got) != 0 {
		t.Fatalf("applied services reported without a runtime: %v", got)
	}
	// The host recovers: the next reconcile converges and records the services again.
	e.sys.mu.Lock()
	e.sys.kernelIgnores = false
	e.sys.kernel = buildKernel(e.active())
	e.sys.mu.Unlock()
	e.must(s)
	if got, v := appliedOf(t, e.role, s); len(got) != 3 || v["state"] != "verified" {
		t.Fatalf("%v, %v", got, v)
	}
}

func TestIdenticalConfigurationWhoseTableAppearsWithinTheWindowConverges(t *testing.T) {
	unlockEncrypted(t)
	e := newTxnEnv(t)
	s := e.explicit(withDoT)
	e.must(s)
	e.sys.mu.Lock()
	e.sys.kernel = map[string]*kSvc{}
	e.sys.pending = buildKernel(e.active())
	e.sys.kernelDelay = 3
	e.sys.mu.Unlock()
	e.role = e.newRole()
	if err := e.converge(s); err != nil {
		t.Fatalf("a table that appears inside the window must converge: %v", err)
	}
}

// ---- fault injection on an encrypted zone ---------------------------------------

func TestFailedReloadOfAnEncryptedZoneRollsBackAndKeepsTheRecordedServices(t *testing.T) {
	unlockEncrypted(t)
	e := newTxnEnv(t)
	e.must(e.explicit(withDoT))
	before := e.active()
	e.sys.reloadFails = 1
	next := strings.Replace(withDoT, `"port":853`, `"port":8853`, 1)
	if err := e.converge(e.explicit(next)); err == nil {
		t.Fatal("expected the reload to fail")
	}
	if e.active() != before || e.lkg() != before {
		t.Fatal("the last known good was not restored")
	}
	got, v := appliedOf(t, e.role, e.explicit(withDoT))
	if strings.Join(got, ",") != "dns-udp,dns-tcp,dot" || v["state"] != "verified" {
		t.Fatalf("after the rollback: %v, %v", got, v)
	}
}

func TestVerificationTimeoutOfAnEncryptedZoneRollsBackAndDoesNotRecordTheCandidate(t *testing.T) {
	unlockEncrypted(t)
	e := newTxnEnv(t)
	e.must(e.explicit(plainTwo))
	before := e.active()
	e.sys.kernelIgnores = true
	err := e.converge(e.explicit(withDoT))
	if err == nil {
		t.Fatal("a configuration the kernel never took was reported applied")
	}
	e.sys.kernelIgnores = false
	if e.active() != before || e.lkg() != before {
		t.Fatal("the plain configuration was not restored")
	}
	var meta lkgMeta
	raw, _ := os.ReadFile(e.role.lkgMetaPath())
	_ = json.Unmarshal(raw, &meta)
	if strings.Contains(strings.Join(meta.Services, ","), "dot") {
		t.Fatalf("the failed candidate's services were recorded: %v", meta.Services)
	}
}

func TestRestartAfterACrashedEncryptedTransactionRecoversAndReportsOnlyVerifiedServices(t *testing.T) {
	unlockEncrypted(t)
	e := newTxnEnv(t)
	e.must(e.explicit(plainTwo))
	crashed := false
	e.sys.onCall = func(name string, args []string) {
		if name == "systemctl" && len(args) > 0 && (args[0] == "reload" || args[0] == "restart") && !crashed {
			crashed = true
			panic("agent killed")
		}
	}
	func() {
		defer func() { _ = recover() }()
		_ = e.converge(e.explicit(withDoT))
	}()
	if !crashed {
		t.Fatal("the crash point was not reached")
	}
	e.sys.onCall = nil
	e.role = e.newRole()
	// Before the new process has converged anything the unverified file is not "applied".
	if got, _ := appliedOf(t, e.role, e.explicit(withDoT)); strings.Contains(strings.Join(got, ","), "dot") {
		t.Fatalf("an unverified service was reported: %v", got)
	}
	if err := e.converge(e.explicit(withDoT)); err != nil {
		t.Fatalf("recovery then apply: %v", err)
	}
	if got, v := appliedOf(t, e.role, e.explicit(withDoT)); len(got) != 3 || v["state"] != "verified" {
		t.Fatalf("%v, %v", got, v)
	}
}

func TestDrainsSurviveEveryFailureAndRecoveryPathOfAnEncryptedZone(t *testing.T) {
	unlockEncrypted(t)
	e := newTxnEnv(t)
	s := e.explicit(withDoT)
	e.must(s)
	if err := e.role.SetDrained(context.Background(), s, "dns-a-1", true); err != nil {
		t.Fatal(err)
	}
	drained := func(when string) {
		t.Helper()
		if w := e.weight("TCP 192.0.2.53:853", "192.0.2.11:53"); w != 0 {
			// the harness addresses the first backend as in TestAdministrativeDrainsSurviveReloadAndRollback
			if w2 := e.weight(v4VS, v4RS); w2 != 0 {
				t.Fatalf("%s: the drained backend has weight %d", when, w2)
			}
		}
		if raw, _ := os.ReadFile(e.role.drainedPath()); !strings.Contains(string(raw), "dns-a-1") {
			t.Fatalf("%s: the drain is not persisted", when)
		}
	}
	e.sys.reloadFails = 1
	_ = e.converge(e.explicit(strings.Replace(withDoT, `"port":853`, `"port":8853`, 1)))
	drained("after a failed reload")
	e.sys.kernelIgnores = true
	_ = e.converge(e.explicit(plainTwo))
	e.sys.kernelIgnores = false
	drained("after a verification timeout")
	e.role = e.newRole()
	e.sys.mu.Lock()
	e.sys.kernel = map[string]*kSvc{}
	e.sys.kernelIgnores = true
	e.sys.mu.Unlock()
	_ = e.converge(s)
	e.sys.mu.Lock()
	e.sys.kernelIgnores = false
	e.sys.kernel = buildKernel(e.active())
	e.sys.mu.Unlock()
	drained("after a refused identical configuration")
	e.must(s)
	drained("after recovery")
}

// ---- R1.1: eligibility, not priority ----------------------------------------------

func TestGateIsAHardFaultGateNotAPriorityPenalty(t *testing.T) {
	unlockEncrypted(t)
	conf := Render(decodeGolden(t, explicitSpec(withDoT)), gIface)
	start := strings.Index(conf, "vrrp_script "+gateScript)
	block := conf[start : start+strings.Index(conf[start:], "\n}\n")]
	if strings.Contains(block, "weight") {
		t.Fatalf("a weight turns FAULT into a priority change; the gate must have none:\n%s", block)
	}
	for _, want := range []string{"init_fail", "fall 3", "rise 2", "timeout 5", "interval 2"} {
		if !strings.Contains(block, want) {
			t.Fatalf("missing %q:\n%s", want, block)
		}
	}
	// Both instances track it, and no tracking line gives it a weight.
	for _, inst := range []string{"vrrp_instance adguard_admin_53 {", "vrrp_instance adguard_admin6_53 {"} {
		i := strings.Index(conf, inst)
		if i < 0 {
			t.Fatalf("no %s in\n%s", inst, conf)
		}
		body := conf[i : i+strings.Index(conf[i:], "\n}\n")]
		if !strings.Contains(body, "track_script {") || !strings.Contains(body, "    "+gateScript+"\n") {
			t.Fatalf("%s does not track the gate:\n%s", inst, body)
		}
	}
	if strings.Contains(conf, gateScript+" weight") {
		t.Fatal("a tracking entry overrides the weight")
	}
}

func TestGateExistsOnlyWhereTheZoneIsDualStackOrSingleStackAsRendered(t *testing.T) {
	unlockEncrypted(t)
	v4only := strings.Replace(explicitSpec(withDoT), `"vip6":"2001:db8:0:1::53/64",`, `"vip6":"",`, 1)
	v4only = strings.Replace(v4only, `"vip6":"`+gv6VIP+`"`, `"vip6":""`, 1)
	conf := Render(decodeGolden(t, v4only), gIface)
	if strings.Count(conf, "    "+gateScript+"\n") != strings.Count(conf, "vrrp_instance ") {
		t.Fatalf("every rendered VRRP instance must track the gate:\n%s", conf)
	}
}

func TestMissingOrIncompatibleVerificationCommandCannotPass(t *testing.T) {
	// The check is the agent binary itself. A binary that does not know the command exits 2
	// in main (usage); a missing binary cannot run; both are non-zero, i.e. a failure.
	// The command that does exist refuses an unreadable file, an unknown option and an unsupported capability.
	if err := VerifyServicesCLI([]string{"--conf", t.TempDir() + "/none"}); err == nil {
		t.Fatal("no configuration passed")
	}
	conf := "# adguard-admin-requires: ipvs.services.v9\n"
	if p := ServiceProblems(conf, "", func(string) bool { return false }); len(p) == 0 {
		t.Fatal("an unknown requirement passed")
	}
}

func TestEnteringAndLeavingTheGateIsARestartAndServiceChangesInsideItAreReloads(t *testing.T) {
	unlockEncrypted(t)
	e := newTxnEnv(t)
	e.must(e.explicit(plainTwo))
	e.sys.resetCalls()
	e.must(e.explicit(withDoT)) // the vrrp_script is outside any virtual_server: restart-class
	if e.sys.called("systemctl restart") == 0 {
		t.Fatalf("adding the gate must be a restart-class change: %v", mutating(e.sys.Calls))
	}
	e.sys.resetCalls()
	e.must(e.explicit(strings.Replace(withDoT, `"port":853`, `"port":8853`, 1))) // virtual_server only
	if e.sys.called("systemctl restart") != 0 || e.sys.called("systemctl reload") == 0 {
		t.Fatalf("a service change under the gate must stay a reload: %v", mutating(e.sys.Calls))
	}
	e.sys.resetCalls()
	e.must(e.explicit(plainTwo)) // removing the gate
	if e.sys.called("systemctl restart") == 0 {
		t.Fatalf("removing the gate must be a restart-class change: %v", mutating(e.sys.Calls))
	}
	if strings.Contains(e.active(), gateScript) {
		t.Fatal("the gate survived its removal")
	}
}

func TestRollbackFromAGatedConfigurationToAPlainOneAndBackKeepsLKGAndDrains(t *testing.T) {
	unlockEncrypted(t)
	e := newTxnEnv(t)
	s := e.explicit(plainTwo)
	e.must(s)
	if err := e.role.SetDrained(context.Background(), s, "dns-a-1", true); err != nil {
		t.Fatal(err)
	}
	plainConf := e.active()
	e.sys.restartFails = 1 // entering the gate needs a restart: it fails, so the plain file must come back
	if err := e.converge(e.explicit(withDoT)); err == nil {
		t.Fatal("expected failure")
	}
	if e.active() != plainConf || e.lkg() != plainConf || strings.Contains(e.active(), gateScript) {
		t.Fatal("the plain last known good was not restored")
	}
	if raw, _ := os.ReadFile(e.role.drainedPath()); !strings.Contains(string(raw), "dns-a-1") {
		t.Fatal("drain lost")
	}
}

func TestGateVerificationDoesNotDependOnVRRPOwnership(t *testing.T) {
	// ServiceProblems takes only the file and the kernel listing: a standby (no VIP) and a master
	// give the same answer, so VRRP readiness can depend on IPVS programming, never the reverse.
	unlockEncrypted(t)
	conf := Render(decodeGolden(t, explicitSpec(withDoT)), gIface)
	e := newTxnEnv(t)
	e.owner.Store(false)
	e.must(e.explicit(withDoT))
	if p := ServiceProblems(conf, listingFor(conf), func(string) bool { return true }); len(p) != 0 {
		t.Fatal(p)
	}
	got, v := appliedOf(t, e.role, e.explicit(withDoT))
	if len(got) != 3 || v["state"] != "verified" {
		t.Fatalf("a standby director must verify its services: %v %v", got, v)
	}
}
