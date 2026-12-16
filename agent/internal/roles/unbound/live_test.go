//go:build unboundlive

// Live tests: REAL packages, a REAL systemd and a REAL Unbound daemon, as root, on a DISPOSABLE host (a runner VM, a QEMU guest or a
// throwaway container with systemd). They are behind a build tag so the normal test run, which forbids skipped tests, never collects
// them; .github/workflows/c2-unbound-live.yml compiles and runs them. They install and purge Unbound, so never run one on a real host.
//
//	go test -c -tags unboundlive -o live.test ./internal/roles/unbound && sudo ./live.test -test.v -test.run TestLive
package unbound

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/roles"
)

func sh(t *testing.T, script string) string {
	t.Helper()
	out, err := exec.Command("bash", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", script, err, out)
	}
	return strings.TrimSpace(string(out))
}

func shOK(script string) (string, error) {
	out, err := exec.Command("bash", "-c", script).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func hashFile(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return "absent"
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// treeHash hashes names, modes and contents under a directory.
func treeHash(root string) string {
	out, _ := shOK(fmt.Sprintf(`[ -e %[1]s ] && (cd %[1]s && find . -type f -o -type l | sort | xargs -r sha256sum 2>/dev/null | sha256sum) || echo absent`, root))
	return out
}

func hostPlatform(t *testing.T) Platform {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		t.Fatal(err)
	}
	id, ver, _ := parseOSRelease(b)
	return Platform{ID: id, Version: ver, Arch: runtime.GOARCH}
}

// clean returns the host to "no Unbound": it removes what a test or a rollback may have left.
func clean(t *testing.T) {
	t.Helper()
	sh(t, `systemctl stop unbound 2>/dev/null || true; systemctl stop nsd 2>/dev/null || true; pkill -x nsd 2>/dev/null || true
dpkg --purge unbound unbound-anchor unbound-host libunbound8 2>/dev/null || true
rm -rf /etc/unbound /var/lib/unbound /run/unbound*`)
}

func liveRole(t *testing.T, stateDir string, hook func(string, []string)) (*Role, Env) {
	t.Helper()
	Matrix = []Support{{Platform: hostPlatform(t), Managed: true, Tier: TierRealVM, Evidence: "live test on this host"}}
	var run execx.Runner = execx.Real{}
	if hook != nil {
		run = &hookRunner{inner: run, hook: hook}
	}
	env := Env{Run: run, IsLoadBalancer: func() bool { return false }}
	return New(env, stateDir), env
}

type hookRunner struct {
	inner execx.Runner
	hook  func(string, []string)
}

func (h *hookRunner) Run(ctx context.Context, n string, a ...string) ([]byte, []byte, error) {
	h.hook(n, a)
	return h.inner.Run(ctx, n, a...)
}
func (h *hookRunner) RunInput(ctx context.Context, in []byte, n string, a ...string) ([]byte, []byte, error) {
	h.hook(n, a)
	return h.inner.RunInput(ctx, in, n, a...)
}
func (h *hookRunner) LookPath(n string) (string, error) { return h.inner.LookPath(n) }

func liveSpec(t *testing.T, r *Role, mod func(*Spec)) *Spec {
	s := Spec{Enabled: true, Requires: []string{Capability}, Settings: Settings{Threads: 2, MsgCacheMiB: 32, RRsetMiB: 64, IPv6: "auto", Port: 5335}, Verify: DefaultVerify}
	if mod != nil {
		mod(&s)
	}
	s.Approval = &Approval{PlanHash: PlanHash(s.Settings, s.Verify), ApprovedBy: "live-test", ApprovedAt: time.Now().UTC().Format(time.RFC3339)}
	b, _ := json.Marshal(s)
	sp, err := r.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	return sp.(*Spec)
}

// sampler watches every listening socket while an installation runs and records any Unbound socket on port 53 or off loopback.
type sampler struct {
	stop chan struct{}
	wg   sync.WaitGroup
	mu   sync.Mutex
	bad  []string
	n    int
}

func startSampler() *sampler {
	s := &sampler{stop: make(chan struct{})}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			select {
			case <-s.stop:
				return
			default:
			}
			out, _ := exec.Command("ss", "-H", "-lntup").Output()
			s.mu.Lock()
			s.n++
			for _, l := range ParseSS(out) {
				if l.Process == "unbound" && (l.Port == 53 || !isLoopback(l.Addr)) {
					s.bad = append(s.bad, l.String())
				}
			}
			s.mu.Unlock()
			time.Sleep(20 * time.Millisecond)
		}
	}()
	return s
}

func (s *sampler) finish(t *testing.T) {
	close(s.stop)
	s.wg.Wait()
	t.Logf("sampled the listening sockets %d times during the installation", s.n)
	if len(s.bad) > 0 {
		t.Fatalf("Unbound bound a forbidden address during installation: %v", s.bad)
	}
	if s.n < 20 {
		t.Fatalf("the sampler barely ran (%d samples)", s.n)
	}
}

func unitFacts(t *testing.T) string {
	return sh(t, `systemctl show unbound -p MainPID -p ActiveEnterTimestampMonotonic -p NRestarts -p ActiveState`)
}

func TestLiveFreshInstallReadyAndQuiet(t *testing.T) {
	clean(t)
	t.Cleanup(func() { clean(t) })
	state := t.TempDir()
	r, env := liveRole(t, state, nil)
	spec := liveSpec(t, r, nil)

	resolvBefore := env.SnapshotResolver(context.Background())
	resolvHash := hashFile("/etc/resolv.conf")
	policyBefore := hashFile("/usr/sbin/policy-rc.d")
	listenersBefore := sh(t, `ss -H -lntup | grep -v unbound | awk '{n=split($5,a,":"); if (a[n]+0 < 32768) print $1,$5}' | sort`)

	smp := startSampler()
	out, err := r.Converge(context.Background(), spec, "h", func(s, m string) { t.Logf("[%s] %s", s, m) })
	smp.finish(t)
	if err != nil || !out.Enabled {
		t.Fatalf("install failed: %v", err)
	}
	rec, _ := LoadRecord(state)
	if rec.Phase != PhaseReady {
		t.Fatalf("phase %s", rec.Phase)
	}
	rep := env.Verify(context.Background(), spec, rec, true)
	b, _ := json.MarshalIndent(rep, "", " ")
	t.Logf("verification:\n%s", b)
	if !rep.Ready {
		t.Fatal("not ready")
	}
	for _, c := range rep.Checks {
		if c.Status != Passed {
			t.Errorf("check %s: %s %s", c.ID, c.Status, c.Detail)
		}
	}
	// the fragment is exactly what the plan generates, owned by root
	if got := hashFile(Fragment); got != rec.FragmentSHA {
		t.Fatal("fragment differs from the record")
	}
	if own := sh(t, `stat -c '%U:%G %a' `+Fragment); own != "root:root 644" {
		t.Fatalf("fragment ownership %q", own)
	}
	// the host's resolver and every other listener are as before; policy-rc.d untouched; AppArmor files unchanged
	if env.SnapshotResolver(context.Background()) != resolvBefore || hashFile("/etc/resolv.conf") != resolvHash {
		t.Fatal("the resolver configuration changed")
	}
	if hashFile("/usr/sbin/policy-rc.d") != policyBefore {
		t.Fatal("policy-rc.d changed")
	}
	if after := sh(t, `ss -H -lntup | grep -v unbound | awk '{n=split($5,a,":"); if (a[n]+0 < 32768) print $1,$5}' | sort`); after != listenersBefore {
		t.Fatalf("other listeners changed:\nbefore:\n%s\nafter:\n%s", listenersBefore, after)
	}
	if v, _ := shOK(`dpkg -V unbound unbound-anchor 2>&1 | grep -i apparmor`); v != "" {
		t.Fatalf("an AppArmor file was modified: %s", v)
	}
	t.Logf("resolvconf unit disabled by the installation: %v", rec.ResolvconfUnitDisabled)
	if u, _ := shOK(`systemctl is-enabled unbound-resolvconf.service 2>&1`); strings.TrimSpace(u) == "enabled" {
		t.Fatal("unbound-resolvconf.service is enabled; it could redirect the resolver")
	}
	t.Logf("platform %s: unbound %s, enabled=%s", hostPlatform(t), rep.Version, sh(t, `systemctl is-enabled unbound`))

	// repeated reconciliation, and an agent restart (a new role over the same state): no package action, no restart
	before := unitFacts(t)
	for i := 0; i < 3; i++ {
		if _, err := r.Converge(context.Background(), spec, "h", func(string, string) {}); err != nil {
			t.Fatalf("reconcile %d: %v", i, err)
		}
	}
	r2, _ := liveRole(t, state, func(n string, a []string) {
		if n == "apt-get" || n == "dpkg" || (n == "systemctl" && len(a) > 0 && (a[0] == "restart" || a[0] == "start" || a[0] == "stop" || a[0] == "reload" || a[0] == "enable" || a[0] == "disable")) {
			t.Errorf("a ready installation must not run %s %v", n, a)
		}
	})
	if _, err := r2.Converge(context.Background(), spec, "h", func(string, string) {}); err != nil {
		t.Fatal(err)
	}
	if after := unitFacts(t); after != before {
		t.Fatalf("the service was disturbed:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

func TestLivePolicyRCdIsPreservedAndNothingStartsEarly(t *testing.T) {
	clean(t)
	t.Cleanup(func() { clean(t); os.Remove("/usr/sbin/policy-rc.d") })
	// an operator's permissive policy: a naive install would start Unbound on port 53 at once
	if err := os.WriteFile("/usr/sbin/policy-rc.d", []byte("#!/bin/sh\n# operator policy, allows everything\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	h := hashFile("/usr/sbin/policy-rc.d")
	state := t.TempDir()
	r, _ := liveRole(t, state, nil)
	spec := liveSpec(t, r, nil)
	smp := startSampler()
	_, err := r.Converge(context.Background(), spec, "h", func(string, string) {})
	smp.finish(t)
	if err != nil {
		t.Fatal(err)
	}
	if hashFile("/usr/sbin/policy-rc.d") != h {
		t.Fatal("the operator's policy-rc.d was modified")
	}
}

func TestLiveExistingInstallationIsRefusedUntouched(t *testing.T) {
	clean(t)
	t.Cleanup(func() { clean(t) })
	// an operator's own Unbound, installed the plain way and configured by hand
	sh(t, `DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends unbound unbound-anchor dns-root-data >/dev/null
printf 'server:\n    interface: 127.0.0.1\n    port: 5399\n' > /etc/unbound/unbound.conf.d/operator.conf
systemctl restart unbound; sleep 2`)
	before := treeHash("/etc/unbound") + treeHash("/var/lib/unbound")
	pid := sh(t, `systemctl show unbound -p MainPID`)
	pkgs := sh(t, `dpkg-query -W | sha256sum`)
	state := t.TempDir()
	r, _ := liveRole(t, state, nil)
	spec := liveSpec(t, r, nil)
	_, err := r.Converge(context.Background(), spec, "h", func(string, string) {})
	d, ok := roles.AsDeterministic(err)
	if err == nil || !ok || d.Class != roles.ClassPolicy || !strings.Contains(err.Error(), "existing_unbound") {
		t.Fatalf("an existing installation must be refused: %v", err)
	}
	if treeHash("/etc/unbound")+treeHash("/var/lib/unbound") != before || sh(t, `systemctl show unbound -p MainPID`) != pid || sh(t, `dpkg-query -W | sha256sum`) != pkgs {
		t.Fatal("the refusal changed the existing installation")
	}
	if _, e := os.Stat(Fragment); e == nil {
		t.Fatal("no fragment may be written beside an existing installation")
	}
}

func TestLivePortConflictIsRefusedBeforeAnyChange(t *testing.T) {
	clean(t)
	t.Cleanup(func() { clean(t) })
	cmd := exec.Command("python3", "-c", "import socket,time\ns=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('127.0.0.1',5335));s.listen(1);print('up',flush=True);time.sleep(120)")
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	bufio.NewReader(out).ReadString('\n')
	r, _ := liveRole(t, t.TempDir(), nil)
	_, err := r.Converge(context.Background(), liveSpec(t, r, nil), "h", func(string, string) {})
	if err == nil || !strings.Contains(err.Error(), "port_conflict") {
		t.Fatalf("%v", err)
	}
	if v, _ := shOK(`dpkg-query -W unbound 2>&1`); strings.Contains(v, "\t") && !strings.Contains(v, "no packages") {
		t.Fatalf("a package was installed: %s", v)
	}
}

func TestLivePackageManagerLockIsWaitedFor(t *testing.T) {
	clean(t)
	t.Cleanup(func() { clean(t) })
	cmd := exec.Command("python3", "-c", "import fcntl,time\nf=open('/var/lib/dpkg/lock-frontend','r+')\nfcntl.lockf(f,fcntl.LOCK_EX)\nprint('locked',flush=True)\ntime.sleep(300)")
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	locked := true
	release := func() {
		if locked {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			locked = false
		}
	}
	t.Cleanup(release)
	bufio.NewReader(out).ReadString('\n')
	state := t.TempDir()
	r, _ := liveRole(t, state, nil)
	spec := liveSpec(t, r, nil)
	_, err := r.Converge(context.Background(), spec, "h", func(string, string) {})
	if err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("a held package-manager lock must be a retryable busy error: %v", err)
	}
	if _, det := roles.AsDeterministic(err); det {
		t.Fatal("must not be deterministic")
	}
	if rec, _ := LoadRecord(state); rec != nil {
		t.Fatalf("nothing may be recorded while busy: %+v", rec)
	}
	release()
	time.Sleep(time.Second)
	if _, err := r.Converge(context.Background(), spec, "h", func(string, string) {}); err != nil {
		t.Fatalf("after the lock is released the installation must proceed: %v", err)
	}
}

func TestLiveInterruptedInstallationResumes(t *testing.T) {
	clean(t)
	t.Cleanup(func() { clean(t) })
	state := t.TempDir()
	done := make(chan struct{})
	r, _ := liveRole(t, state, func(n string, a []string) {
		// the agent is killed after the packages are unpacked and before anything is configured
		if n == "dpkg" && len(a) > 0 && a[0] == "--configure" {
			close(done)
			runtime.Goexit()
		}
	})
	spec := liveSpec(t, r, nil)
	go func() { _, _ = r.Converge(context.Background(), spec, "h", func(string, string) {}) }()
	select {
	case <-done:
	case <-time.After(15 * time.Minute):
		t.Fatal("the interruption point was never reached")
	}
	time.Sleep(500 * time.Millisecond)
	rec, _ := LoadRecord(state)
	if rec == nil || rec.Phase != PhaseUnpacked {
		t.Fatalf("expected an unpacked record, got %+v", rec)
	}
	st := sh(t, `dpkg-query -W -f '${Package} ${db:Status-Abbrev}\n' unbound`)
	if !strings.Contains(st, "iU") {
		t.Fatalf("the packages should be unpacked and unconfigured: %s", st)
	}
	if v, _ := shOK(`ss -H -lntup | grep unbound`); v != "" {
		t.Fatalf("nothing may be listening yet: %s", v)
	}
	// a new agent process resumes from the record, without downloading or unpacking again
	r2, _ := liveRole(t, state, func(n string, a []string) {
		if n == "apt-get" || (n == "dpkg" && len(a) > 0 && a[0] == "--unpack") {
			t.Errorf("a resumed installation must not repeat %s %v", n, a)
		}
	})
	if _, err := r2.Converge(context.Background(), spec, "h", func(string, string) {}); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if rec, _ := LoadRecord(state); rec.Phase != PhaseReady {
		t.Fatalf("phase %s", rec.Phase)
	}
}

func TestLiveInvalidConfigurationIsRejectedAndRolledBack(t *testing.T) {
	clean(t)
	t.Cleanup(func() { clean(t) })
	state := t.TempDir()
	r, _ := liveRole(t, state, func(n string, a []string) {
		// corrupt the staged candidate just before it is checked
		if n == "unbound-checkconf" && len(a) == 1 && strings.Contains(a[0], "stage.conf") {
			_ = os.WriteFile(a[0], []byte("server:\n    no-such-option: yes\n"), 0o600)
		}
	})
	_, err := r.Converge(context.Background(), liveSpec(t, r, nil), "h", func(string, string) {})
	d, ok := roles.AsDeterministic(err)
	if err == nil || !ok || d.Class != roles.ClassRejected || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("%v", err)
	}
	assertPristine(t)
	if v, _ := shOK(`ss -H -lntup | grep unbound`); v != "" {
		t.Fatalf("Unbound must never have started: %s", v)
	}
}

func TestLiveFailedStartIsRolledBack(t *testing.T) {
	clean(t)
	t.Cleanup(func() { clean(t) })
	state := t.TempDir()
	r, _ := liveRole(t, state, func(n string, a []string) {
		// an option the daemon rejects, placed after the staged check, so the START fails
		if n == "dpkg" && len(a) == 2 && a[0] == "--configure" && a[1] == "unbound" {
			_ = os.WriteFile("/etc/unbound/unbound.conf.d/95-test-break.conf", []byte("server:\n    interface: 192.0.2.77\n"), 0o644)
		}
	})
	_, err := r.Converge(context.Background(), liveSpec(t, r, nil), "h", func(string, string) {})
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("a daemon that cannot start must roll the installation back: %v", err)
	}
	os.Remove("/etc/unbound/unbound.conf.d/95-test-break.conf")
	assertPristine(t)
}

func assertPristine(t *testing.T) {
	t.Helper()
	if v, _ := shOK(`dpkg-query -W -f '${Package} ${db:Status-Abbrev}\n' unbound unbound-anchor 2>/dev/null | grep -E ' (ii|iU|iF|hi|iH)'`); v != "" {
		t.Fatalf("packages are left behind: %s", v)
	}
	if _, e := os.Stat(Fragment); e == nil {
		t.Fatal("the agent's fragment is left behind")
	}
	if v, _ := shOK(`dpkg --audit`); v != "" {
		t.Fatalf("dpkg is left inconsistent: %s", v)
	}
}

// TestLiveLocalSignedZoneDNSSEC proves the verifier against a REAL validating Unbound and REAL signed zones, with no external network.
func TestLiveLocalSignedZoneDNSSEC(t *testing.T) {
	clean(t)
	t.Cleanup(func() { clean(t) })
	state := t.TempDir()
	r, env := liveRole(t, state, nil)
	spec := liveSpec(t, r, nil)
	if _, err := r.Converge(context.Background(), spec, "h", func(string, string) {}); err != nil {
		t.Fatal(err)
	}
	sh(t, `bash `+os.Getenv("C2_SIGNED_ZONES"))
	rec, _ := LoadRecord(state)
	local := *spec
	local.Verify = Verify{Signed: "sec.zonetest", Bogus: "bad.zonetest"}
	rep := env.Verify(context.Background(), &local, rec, true)
	b, _ := json.MarshalIndent(rep, "", " ")
	t.Logf("%s", b)
	for _, id := range []string{"resolution", "dnssec_valid", "dnssec_bogus"} {
		if c, ok := rep.Get(id); !ok || c.Status != Passed {
			t.Errorf("%s: %+v", id, c)
		}
	}
	// and the verifier is not fooled the other way round: a valid zone named as the "bogus" one must fail the check
	swapped := local
	swapped.Verify = Verify{Signed: "sec.zonetest", Bogus: "sec.zonetest2"}
	_ = swapped
	inv := local
	inv.Verify = Verify{Signed: "bad.zonetest", Bogus: "sec.zonetest"}
	rep2 := env.Verify(context.Background(), &inv, rec, true)
	if c, _ := rep2.Get("dnssec_valid"); c.Status != Failed {
		t.Fatalf("a zone with expired signatures must NOT count as authenticated: %+v", c)
	}
	if c, _ := rep2.Get("dnssec_bogus"); c.Status != Failed {
		t.Fatalf("a valid zone must NOT count as rejected: %+v", c)
	}
	if rep2.Ready {
		t.Fatal("must not be ready")
	}
}

// TestLiveAfterReboot runs after the host was really rebooted: the installation must have come back by itself, and the agent must
// record that it saw it working under a new boot.
func TestLiveAfterReboot(t *testing.T) {
	state := os.Getenv("C2_STATE")
	if state == "" {
		t.Fatal("C2_STATE is required")
	}
	r, env := liveRole(t, state, nil)
	rec, _ := LoadRecord(state)
	if rec == nil || rec.Phase != PhaseReady {
		t.Fatalf("no ready installation recorded: %+v", rec)
	}
	oldBoot := rec.BootID
	spec := liveSpec(t, r, nil)
	if _, err := r.Converge(context.Background(), spec, "h", func(string, string) {}); err != nil {
		t.Fatalf("the installation did not survive the reboot: %v", err)
	}
	rec, _ = LoadRecord(state)
	if len(rec.RebootVerified) == 0 || rec.RebootVerified[len(rec.RebootVerified)-1].BootID == oldBoot {
		t.Fatalf("no reboot proof recorded: %+v (old boot %s)", rec.RebootVerified, oldBoot)
	}
	// a resolver that has just booted has a cold cache and the network may still be settling: give the network checks some time, as
	// the role does (it re-verifies on its own schedule). Everything else must already be right.
	var rep Report
	for i := 0; i < 8; i++ {
		if rep = env.Verify(context.Background(), spec, rec, true); rep.Ready {
			break
		}
		time.Sleep(15 * time.Second)
	}
	if !rep.Ready {
		t.Fatalf("%+v", rep)
	}
	up := sh(t, `systemctl show unbound -p ActiveEnterTimestamp`)
	t.Logf("after reboot: %s; boot %s -> %s", up, oldBoot, rec.BootID)
	if ok, _ := regexp.MatchString(`ActiveEnterTimestamp=.+`, up); !ok {
		t.Fatal("service not active")
	}
}

// TestLiveInstallForReboot installs and LEAVES the installation (no cleanup), for a reboot test that follows. The state directory is
// fixed so TestLiveAfterReboot can find it.
func TestLiveInstallForReboot(t *testing.T) {
	clean(t)
	state := os.Getenv("C2_STATE")
	if state == "" {
		t.Fatal("C2_STATE is required")
	}
	_ = os.RemoveAll(state)
	r, env := liveRole(t, state, nil)
	spec := liveSpec(t, r, nil)
	if _, err := r.Converge(context.Background(), spec, "h", func(s, m string) { t.Logf("[%s] %s", s, m) }); err != nil {
		t.Fatal(err)
	}
	rec, _ := LoadRecord(state)
	if rep := env.Verify(context.Background(), spec, rec, true); !rep.Ready {
		t.Fatalf("not ready before the reboot: %+v", rep)
	}
	t.Logf("ready under boot %s; enabled=%s", rec.BootID, sh(t, `systemctl is-enabled unbound`))
}
